use std::sync::{
    mpsc::{Receiver, Sender, TryRecvError},
    Arc, Weak,
};

use windows::Win32::Storage::CloudFilters::{
    CfDisconnectSyncRoot, CF_CONNECTION_KEY,
};

use crate::filter::{Callbacks, RawConnectionKey};

/// A handle to the current session for a given sync root.
///
/// [Connection] will disconnect when dropped. Note that this
/// does **NOT** mean the sync root will be unregistered. To do so, call
/// [SyncRootId::unregister][crate::root::SyncRootId::unregister].
#[derive(Debug)]
pub struct Connection<F> {
    connection_key: RawConnectionKey,

    cancel_token: Sender<()>,
    watcher_result: Receiver<windows::core::Result<windows::core::Result<()>>>,
    watcher_error: Option<windows::core::Error>,
    watcher_stopped: bool,

    registration: Option<(Arc<Callbacks>, Arc<Weak<F>>)>,
    filter: Arc<F>,
}

// this struct could house many more windows api functions, although they all seem to do nothing
// according to the threads on microsoft q&a
impl<T> Connection<T> {
    pub(crate) fn new(
        connection_key: RawConnectionKey,
        cancel_token: Sender<()>,
        watcher_result: Receiver<
            windows::core::Result<windows::core::Result<()>>,
        >,
        callbacks: Arc<Callbacks>,
        filter: Arc<T>,
        context: Arc<Weak<T>>,
    ) -> Self {
        Self {
            connection_key,
            cancel_token,
            watcher_result,
            watcher_error: None,
            watcher_stopped: false,
            registration: Some((callbacks, context)),
            filter,
        }
    }

    /// A raw connection key used to identify the connection.
    pub fn connection_key(&self) -> RawConnectionKey {
        self.connection_key
    }

    /// A reference to the inner [SyncFilter][crate::filter::SyncFilter] struct.
    pub fn filter(&self) -> &T {
        &self.filter
    }

    /// Disconnects the sync root and waits for the watcher to stop.
    ///
    /// A terminal watcher error is logged without failing disconnect.
    ///
    /// # Errors
    /// Returns an error if native disconnect fails or the watcher reports an
    /// error before it finishes. In both cases disconnect can be retried.
    pub fn disconnect(&mut self) -> windows::core::Result<()> {
        let key = self.connection_key;
        self.disconnect_with(|| {
            // SAFETY: The key belongs to this live registration.
            unsafe { CfDisconnectSyncRoot(CF_CONNECTION_KEY(key)) }
        })
    }

    fn disconnect_with(
        &mut self,
        disconnect: impl FnOnce() -> windows::core::Result<()>,
    ) -> windows::core::Result<()> {
        if self.registration.is_some() {
            disconnect()?;
            self.registration = None;
        }
        if self.watcher_stopped {
            return Ok(());
        }

        let _ = self.cancel_token.send(());
        let terminal = loop {
            let message = if let Some(error) = &self.watcher_error {
                match self.watcher_result.try_recv() {
                    Ok(message) => Some(message),
                    Err(TryRecvError::Empty) => return Err(error.clone()),
                    Err(TryRecvError::Disconnected) => None,
                }
            } else {
                self.watcher_result.recv().ok()
            };
            match message {
                Some(Ok(outcome)) => break Some(outcome),
                Some(Err(error)) => self.watcher_error = Some(error),
                None => break None,
            }
        };
        self.watcher_stopped = true;
        self.watcher_error = None;
        match terminal {
            Some(Ok(())) => {}
            Some(Err(error)) => {
                log::error!("root watcher stopped with an error: {:?}", error);
            }
            None => {
                log::error!(
                    "root watcher stopped without reporting its result"
                );
            }
        }
        Ok(())
    }
}

impl<T> Drop for Connection<T> {
    fn drop(&mut self) {
        if let Err(e) = self.disconnect() {
            if let Some(registration) = self.registration.take() {
                // Native code may still use the table and context pointers.
                // The context only holds a weak reference to the filter.
                std::mem::forget(registration);
                let _ = self.cancel_token.send(());
                log::error!("failed to disconnect sync root: {:?}", e);
            } else {
                log::error!("root watcher is still stopping: {:?}", e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use windows::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_GEN_FAILURE};

    #[test]
    fn disconnect_retries_after_early_watcher_error() {
        let (cancel_tx, _cancel_rx) = mpsc::channel();
        let (result_tx, result_rx) = mpsc::channel();
        let mut connection = Connection::new(
            0,
            cancel_tx,
            result_rx,
            Arc::new([Default::default(); 14]),
            Arc::new(()),
            Arc::new(Weak::new()),
        );
        let early_error = ERROR_ACCESS_DENIED.to_hresult();
        result_tx
            .send(Err(windows::core::Error::from(early_error)))
            .unwrap();

        assert_eq!(
            connection.disconnect_with(|| Ok(())).unwrap_err().code(),
            early_error
        );
        assert_eq!(connection.disconnect().unwrap_err().code(), early_error);

        result_tx.send(Ok(Ok(()))).unwrap();
        connection.disconnect().expect("watcher stopped");
    }

    #[test]
    fn terminal_watcher_error_does_not_fail_disconnect() {
        let (cancel_tx, _cancel_rx) = mpsc::channel();
        let (result_tx, result_rx) = mpsc::channel();
        let mut connection = Connection::new(
            0,
            cancel_tx,
            result_rx,
            Arc::new([Default::default(); 14]),
            Arc::new(()),
            Arc::new(Weak::new()),
        );
        result_tx
            .send(Ok(Err(windows::core::Error::from(
                ERROR_GEN_FAILURE.to_hresult(),
            ))))
            .unwrap();

        connection
            .disconnect_with(|| Ok(()))
            .expect("watcher stopped");
        connection.disconnect().expect("already stopped");
    }

    #[test]
    fn failed_disconnect_can_be_retried_without_repeating_success() {
        let (cancel_tx, _cancel_rx) = mpsc::channel();
        let (result_tx, result_rx) = mpsc::channel();
        let callbacks = Arc::new([Default::default(); 14]);
        let filter = Arc::new(());
        let context = Arc::new(Arc::downgrade(&filter));
        let table_lifetime = Arc::downgrade(&callbacks);
        let context_lifetime = Arc::downgrade(&context);
        let mut connection = Connection::new(
            0, cancel_tx, result_rx, callbacks, filter, context,
        );

        let error = connection.disconnect_with(|| {
            Err(windows::core::Error::from(ERROR_ACCESS_DENIED.to_hresult()))
        });
        assert_eq!(error.unwrap_err().code(), ERROR_ACCESS_DENIED.to_hresult());
        assert!(table_lifetime.upgrade().is_some());
        assert!(context_lifetime.upgrade().is_some());

        result_tx.send(Ok(Ok(()))).unwrap();
        connection
            .disconnect_with(|| Ok(()))
            .expect("retry succeeds");
        assert!(table_lifetime.upgrade().is_none());
        assert!(context_lifetime.upgrade().is_none());
        connection.disconnect().expect("already disconnected");
    }
}

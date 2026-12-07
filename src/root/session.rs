use std::{
    fs::OpenOptions,
    mem::{self, MaybeUninit},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::{Path, PathBuf},
    sync::{
        mpsc::{self, Receiver, Sender, TryRecvError},
        Arc,
    },
    thread,
    time::Duration,
};

use widestring::{U16CString, U16Str};
use windows::{
    core::{self, PCWSTR},
    Win32::{
        Foundation::{
            ERROR_IO_INCOMPLETE, ERROR_NOT_FOUND, ERROR_OPERATION_ABORTED,
            HANDLE,
        },
        Storage::{
            CloudFilters::{self, CfConnectSyncRoot, CF_CONNECT_FLAGS},
            FileSystem::{
                ReadDirectoryChangesW, FILE_FLAG_BACKUP_SEMANTICS,
                FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
                FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_NOTIFY_INFORMATION,
            },
        },
        System::IO::{CancelIoEx, GetOverlappedResult},
    },
};

use crate::{
    filter::{self, AsyncBridge, Filter, SyncFilter},
    root::connect::Connection,
    utility::LocalBoxFuture,
};

/// A builder to create a new connection for the sync root at the specified path.
#[derive(Debug, Clone, Copy)]
pub struct Session(CF_CONNECT_FLAGS);

impl Session {
    /// Create a new [Session].
    pub fn new() -> Self {
        Self::default()
    }

    /// The [Session::block_implicit_hydration] flag will prevent
    /// implicit placeholder hydrations from invoking
    /// [SyncFilter::fetch_data][crate::filter::SyncFilter::fetch_data]. This could occur when an
    /// anti-virus is scanning file system activity on files within the sync root.
    ///
    /// A call to the [Placeholder::hydrate][crate::placeholder::Placeholder::hydrate] trait will not be blocked by this flag.
    pub fn block_implicit_hydration(mut self) -> Self {
        self.0 |= CloudFilters::CF_CONNECT_FLAG_BLOCK_SELF_IMPLICIT_HYDRATION;
        self
    }

    /// Initiates a connection to the sync root with the given [SyncFilter].
    pub fn connect<P, F>(
        self,
        path: P,
        filter: F,
    ) -> core::Result<Connection<F>>
    where
        P: AsRef<Path>,
        F: SyncFilter + 'static,
    {
        let filter = Arc::new(filter);
        let callbacks = Arc::new(filter::callbacks::<F>());
        let context = Arc::new(Arc::downgrade(&filter));
        let (cancel_token, watcher_result, start) =
            spawn_root_watcher(path.as_ref().to_path_buf(), filter.clone())?;
        // SAFETY: Both allocations outlive the native registration.
        let key = unsafe {
            CfConnectSyncRoot(
                PCWSTR(
                    U16CString::from_os_str(path.as_ref())
                        .expect("not contains nul")
                        .as_ptr(),
                ),
                Arc::as_ptr(&callbacks).cast(),
                Some(Arc::as_ptr(&context).cast()),
                // This is enabled by default to remove the Option requirement around various fields of the
                // [Request][crate::Request] struct
                self.0
                    | CloudFilters::CF_CONNECT_FLAG_REQUIRE_FULL_FILE_PATH
                    | CloudFilters::CF_CONNECT_FLAG_REQUIRE_PROCESS_INFO,
            )
        }?;

        let connection = Connection::new(
            key.0,
            cancel_token,
            watcher_result,
            callbacks,
            filter,
            context,
        );
        let _ = start.send(());
        Ok(connection)
    }

    /// Initiates a connection to the sync root with the given [Filter].
    pub fn connect_async<P, F, B>(
        self,
        path: P,
        filter: F,
        block_on: B,
    ) -> core::Result<Connection<AsyncBridge<F, B>>>
    where
        P: AsRef<Path>,
        F: Filter + 'static,
        B: Fn(LocalBoxFuture<'_, ()>) + Send + Sync + 'static,
    {
        self.connect(path, AsyncBridge::new(filter, block_on))
    }
}

impl Default for Session {
    fn default() -> Self {
        Self(CloudFilters::CF_CONNECT_FLAG_NONE)
    }
}

fn spawn_root_watcher<T: SyncFilter + 'static>(
    path: PathBuf,
    filter: Arc<T>,
) -> core::Result<(
    Sender<()>,
    Receiver<core::Result<core::Result<()>>>,
    Sender<()>,
)> {
    let sync_root = OpenOptions::new()
        .access_mode(FILE_LIST_DIRECTORY.0)
        .custom_flags((FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED).0)
        .open(&path)?;
    let (tx, rx) = mpsc::channel();
    let (result_tx, result_rx) = mpsc::channel();
    let (start_tx, start_rx) = mpsc::channel();
    thread::Builder::new().spawn(move || {
        if start_rx.recv().is_err() {
            return;
        }
        let result = (|| {
            const CHANGE_BUF_SIZE: usize = 1024;
            let mut changes_buf =
                MaybeUninit::<[u8; CHANGE_BUF_SIZE]>::zeroed();
            let mut overlapped = MaybeUninit::zeroed();
            let mut transferred = MaybeUninit::zeroed();

            while matches!(rx.try_recv(), Err(TryRecvError::Empty)) {
                unsafe {
                    ReadDirectoryChangesW(
                        HANDLE(sync_root.as_raw_handle() as _),
                        changes_buf.as_mut_ptr() as *mut _,
                        CHANGE_BUF_SIZE as _,
                        true,
                        FILE_NOTIFY_CHANGE_ATTRIBUTES,
                        None,
                        Some(overlapped.as_mut_ptr()),
                        None,
                    )
                }?;

                loop {
                    if let Err(e) = unsafe {
                        GetOverlappedResult(
                            HANDLE(sync_root.as_raw_handle() as _),
                            overlapped.as_ptr(),
                            transferred.as_mut_ptr(),
                            false,
                        )
                    } {
                        if e.code() != ERROR_IO_INCOMPLETE.to_hresult() {
                            return Err(e);
                        }
                        if !matches!(rx.try_recv(), Err(TryRecvError::Empty)) {
                            return finish_pending_read(
                                unsafe {
                                    CancelIoEx(
                                        HANDLE(sync_root.as_raw_handle() as _),
                                        Some(overlapped.as_ptr()),
                                    )
                                },
                                || unsafe {
                                    GetOverlappedResult(
                                        HANDLE(sync_root.as_raw_handle() as _),
                                        overlapped.as_ptr(),
                                        transferred.as_mut_ptr(),
                                        true,
                                    )
                                },
                                &result_tx,
                            );
                        }

                        thread::sleep(Duration::from_millis(300));
                        continue;
                    }

                    if unsafe { transferred.assume_init() } == 0 {
                        break;
                    }

                    let mut changes = Vec::with_capacity(8);
                    let mut entry =
                        changes_buf.as_ptr() as *const FILE_NOTIFY_INFORMATION;
                    loop {
                        let relative = unsafe {
                            U16Str::from_ptr(
                                &(*entry).FileName as *const _,
                                (*entry).FileNameLength as usize
                                    / mem::size_of::<u16>(),
                            )
                        };

                        changes.push(path.join(relative.to_os_string()));

                        if unsafe { *entry }.NextEntryOffset == 0 {
                            break;
                        }
                        entry = unsafe {
                            entry.byte_add((*entry).NextEntryOffset as _)
                        };
                    }

                    filter.state_changed(changes);
                    break;
                }
            }
            Ok(())
        })();
        drop(sync_root);
        drop(filter);
        if let Err(e) = result_tx.send(Ok(result)) {
            if let Ok(Err(error)) = e.0 {
                log::error!("root watcher stopped with an error: {:?}", error);
            }
        }
    })?;

    Ok((tx, result_rx, start_tx))
}

fn finish_pending_read(
    cancellation: core::Result<()>,
    mut complete: impl FnMut() -> core::Result<()>,
    result_tx: &Sender<core::Result<core::Result<()>>>,
) -> core::Result<()> {
    if let Err(error) = cancellation {
        if error.code() != ERROR_NOT_FOUND.to_hresult() {
            let error = core::Error::new(
                error.code(),
                format!("cancel root watcher: {error}"),
            );
            if result_tx.send(Err(error.clone())).is_err() {
                log::error!("root watcher cancellation failed: {:?}", error);
            }
        }
    }
    // The worker retains the buffer and OVERLAPPED until the read finishes.

    loop {
        match complete() {
            Err(error) if error.code() == ERROR_IO_INCOMPLETE.to_hresult() => {
                continue
            }
            Err(error)
                if error.code() == ERROR_OPERATION_ABORTED.to_hresult() =>
            {
                return Ok(())
            }
            result => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::Foundation::ERROR_ACCESS_DENIED;

    #[test]
    fn cancellation_failure_is_reported_before_pending_io_finishes() {
        let (result_tx, result_rx) = mpsc::channel();
        let (finish_tx, finish_rx) = mpsc::channel();
        let error = core::Error::from(ERROR_ACCESS_DENIED.to_hresult());
        let expected = error.code();
        let worker = thread::spawn(move || {
            finish_pending_read(
                Err(error),
                || {
                    finish_rx.recv().unwrap();
                    Err(core::Error::from(ERROR_OPERATION_ABORTED.to_hresult()))
                },
                &result_tx,
            )
        });

        assert_eq!(
            result_rx
                .recv_timeout(Duration::from_secs(1))
                .unwrap()
                .unwrap_err()
                .code(),
            expected,
        );
        assert!(!worker.is_finished());
        finish_tx.send(()).unwrap();
        worker.join().unwrap().unwrap();
    }

    #[test]
    fn cancellation_race_and_terminal_errors_are_distinguished() {
        let (result_tx, result_rx) = mpsc::channel();
        let result = finish_pending_read(
            Err(core::Error::from(ERROR_NOT_FOUND.to_hresult())),
            || Ok(()),
            &result_tx,
        );
        assert!(result.is_ok());
        assert!(result_rx.try_recv().is_err());

        let mut calls = 0;
        let result = finish_pending_read(
            Ok(()),
            || {
                calls += 1;
                if calls == 1 {
                    Err(core::Error::from(ERROR_IO_INCOMPLETE.to_hresult()))
                } else {
                    Err(core::Error::from(ERROR_OPERATION_ABORTED.to_hresult()))
                }
            },
            &result_tx,
        );
        assert!(result.is_ok());
        assert_eq!(calls, 2);

        let result = finish_pending_read(
            Ok(()),
            || Err(core::Error::from(ERROR_ACCESS_DENIED.to_hresult())),
            &result_tx,
        );
        assert_eq!(
            result.unwrap_err().code(),
            ERROR_ACCESS_DENIED.to_hresult()
        );
    }
}

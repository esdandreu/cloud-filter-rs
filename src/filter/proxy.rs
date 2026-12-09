#![allow(clippy::missing_safety_doc)]

use std::{
    ops::Range,
    sync::{Arc, Weak},
};

use windows::Win32::Storage::CloudFilters::{
    self, CF_CALLBACK_INFO, CF_CALLBACK_PARAMETERS, CF_CALLBACK_REGISTRATION,
};

use crate::{
    command::{self, Fallible},
    error::CloudErrorKind,
    filter::{info, ticket, Request, SyncFilter},
};

pub type Callbacks = [CF_CALLBACK_REGISTRATION; 14];

macro_rules! callbacks {
    ($([$type:path, $name:ident]),*) => {
        [
            $(
                CF_CALLBACK_REGISTRATION {
                    Type: $type,
                    Callback: Some($name::<T>),
                },
            )*
            CF_CALLBACK_REGISTRATION {
                Type: CloudFilters::CF_CALLBACK_TYPE_NONE,
                Callback: None,
            },
        ]
    };
}

// TODO: const this
pub fn callbacks<T: SyncFilter + 'static>() -> Callbacks {
    callbacks!(
        [CloudFilters::CF_CALLBACK_TYPE_FETCH_DATA, fetch_data],
        [CloudFilters::CF_CALLBACK_TYPE_VALIDATE_DATA, validate_data],
        [
            CloudFilters::CF_CALLBACK_TYPE_CANCEL_FETCH_DATA,
            cancel_fetch_data
        ],
        [
            CloudFilters::CF_CALLBACK_TYPE_FETCH_PLACEHOLDERS,
            fetch_placeholders
        ],
        [
            CloudFilters::CF_CALLBACK_TYPE_CANCEL_FETCH_PLACEHOLDERS,
            cancel_fetch_placeholders
        ],
        [
            CloudFilters::CF_CALLBACK_TYPE_NOTIFY_FILE_OPEN_COMPLETION,
            notify_file_open_completion
        ],
        [
            CloudFilters::CF_CALLBACK_TYPE_NOTIFY_FILE_CLOSE_COMPLETION,
            notify_file_close_completion
        ],
        [
            CloudFilters::CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE,
            notify_dehydrate
        ],
        [
            CloudFilters::CF_CALLBACK_TYPE_NOTIFY_DEHYDRATE_COMPLETION,
            notify_dehydrate_completion
        ],
        [CloudFilters::CF_CALLBACK_TYPE_NOTIFY_DELETE, notify_delete],
        [
            CloudFilters::CF_CALLBACK_TYPE_NOTIFY_DELETE_COMPLETION,
            notify_delete_completion
        ],
        [CloudFilters::CF_CALLBACK_TYPE_NOTIFY_RENAME, notify_rename],
        [
            CloudFilters::CF_CALLBACK_TYPE_NOTIFY_RENAME_COMPLETION,
            notify_rename_completion
        ]
    )
}

fn failure_range(offset: i64, length: i64, file_size: i64) -> Range<i64> {
    const ALIGNMENT: u64 = 4096;
    let end = if length == -1 {
        file_size
    } else {
        offset.saturating_add(length)
    };
    // CfExecute only fails I/O that overlaps this range and requires page
    // boundaries except at EOF.
    let start = (offset as u64 / ALIGNMENT * ALIGNMENT) as i64;
    let end = (end as u64)
        .next_multiple_of(ALIGNMENT)
        .min(file_size as u64) as i64;
    start..end
}

pub unsafe extern "system" fn fetch_data<T: SyncFilter + 'static>(
    info: *const CF_CALLBACK_INFO,
    params: *const CF_CALLBACK_PARAMETERS,
) {
    let request = Request::new(*info);
    let connection_key = request.connection_key();
    let transfer_key = request.transfer_key();
    let fetch = &(*params).Anonymous.FetchData;
    let result =
        filter_from_info::<T>(info).map_or(Err(CloudErrorKind::ProviderNotRunning), |filter| {
            filter.fetch_data(
                request,
                ticket::FetchData::new(connection_key, transfer_key),
                info::FetchData(*fetch),
            )
        });
    if let Err(error) = result {
        let range = failure_range(
            fetch.RequiredFileOffset,
            fetch.RequiredLength,
            (*info).FileSize,
        );
        if let Err(failure) = command::Write::fail(connection_key, transfer_key, error, range) {
            log::error!("failed to report fetch_data error to filter: {:?}", failure);
        }
    }
}

pub unsafe extern "system" fn validate_data<T: SyncFilter + 'static>(
    info: *const CF_CALLBACK_INFO,
    params: *const CF_CALLBACK_PARAMETERS,
) {
    let request = Request::new(*info);
    let connection_key = request.connection_key();
    let transfer_key = request.transfer_key();
    let validate = &(*params).Anonymous.ValidateData;
    let result =
        filter_from_info::<T>(info).map_or(Err(CloudErrorKind::ProviderNotRunning), |filter| {
            filter.validate_data(
                request,
                ticket::ValidateData::new(connection_key, transfer_key),
                info::ValidateData(*validate),
            )
        });
    if let Err(error) = result {
        let range = failure_range(
            validate.RequiredFileOffset,
            validate.RequiredLength,
            (*info).FileSize,
        );
        if let Err(failure) = command::Validate::fail(connection_key, transfer_key, error, range) {
            log::error!(
                "failed to report validate_data error to filter: {:?}",
                failure
            );
        }
    }
}

pub unsafe extern "system" fn cancel_fetch_data<T: SyncFilter + 'static>(
    info: *const CF_CALLBACK_INFO,
    params: *const CF_CALLBACK_PARAMETERS,
) {
    if let Some(filter) = filter_from_info::<T>(info) {
        filter.cancel_fetch_data(
            Request::new(*info),
            info::CancelFetchData((*params).Anonymous.Cancel),
        );
    }
}

pub unsafe extern "system" fn fetch_placeholders<T: SyncFilter + 'static>(
    info: *const CF_CALLBACK_INFO,
    params: *const CF_CALLBACK_PARAMETERS,
) {
    let request = Request::new(*info);
    let connection_key = request.connection_key();
    let transfer_key = request.transfer_key();
    let result =
        filter_from_info::<T>(info).map_or(Err(CloudErrorKind::ProviderNotRunning), |filter| {
            filter.fetch_placeholders(
                request,
                ticket::FetchPlaceholders::new(connection_key, transfer_key),
                info::FetchPlaceholders((*params).Anonymous.FetchPlaceholders),
            )
        });
    if let Err(error) = result {
        if let Err(failure) = command::CreatePlaceholders::fail(connection_key, transfer_key, error)
        {
            log::error!(
                "failed to report fetch_placeholders error to filter: {:?}",
                failure
            );
        }
    }
}

pub unsafe extern "system" fn cancel_fetch_placeholders<T: SyncFilter + 'static>(
    info: *const CF_CALLBACK_INFO,
    params: *const CF_CALLBACK_PARAMETERS,
) {
    if let Some(filter) = filter_from_info::<T>(info) {
        filter.cancel_fetch_placeholders(
            Request::new(*info),
            info::CancelFetchPlaceholders((*params).Anonymous.Cancel),
        );
    }
}

pub unsafe extern "system" fn notify_file_open_completion<T: SyncFilter + 'static>(
    info: *const CF_CALLBACK_INFO,
    params: *const CF_CALLBACK_PARAMETERS,
) {
    if let Some(filter) = filter_from_info::<T>(info) {
        filter.opened(
            Request::new(*info),
            info::Opened((*params).Anonymous.OpenCompletion),
        );
    }
}

pub unsafe extern "system" fn notify_file_close_completion<T: SyncFilter + 'static>(
    info: *const CF_CALLBACK_INFO,
    params: *const CF_CALLBACK_PARAMETERS,
) {
    if let Some(filter) = filter_from_info::<T>(info) {
        filter.closed(
            Request::new(*info),
            info::Closed((*params).Anonymous.CloseCompletion),
        );
    }
}

pub unsafe extern "system" fn notify_dehydrate<T: SyncFilter + 'static>(
    info: *const CF_CALLBACK_INFO,
    params: *const CF_CALLBACK_PARAMETERS,
) {
    let request = Request::new(*info);
    let connection_key = request.connection_key();
    let transfer_key = request.transfer_key();
    let result =
        filter_from_info::<T>(info).map_or(Err(CloudErrorKind::ProviderNotRunning), |filter| {
            filter.dehydrate(
                request,
                ticket::Dehydrate::new(connection_key, transfer_key),
                info::Dehydrate((*params).Anonymous.Dehydrate),
            )
        });
    if let Err(error) = result {
        if let Err(failure) = command::Dehydrate::fail(connection_key, transfer_key, error) {
            log::error!("failed to report dehydrate error to filter: {:?}", failure);
        }
    }
}

pub unsafe extern "system" fn notify_dehydrate_completion<T: SyncFilter + 'static>(
    info: *const CF_CALLBACK_INFO,
    params: *const CF_CALLBACK_PARAMETERS,
) {
    if let Some(filter) = filter_from_info::<T>(info) {
        filter.dehydrated(
            Request::new(*info),
            info::Dehydrated((*params).Anonymous.DehydrateCompletion),
        );
    }
}

pub unsafe extern "system" fn notify_delete<T: SyncFilter + 'static>(
    info: *const CF_CALLBACK_INFO,
    params: *const CF_CALLBACK_PARAMETERS,
) {
    let request = Request::new(*info);
    let connection_key = request.connection_key();
    let transfer_key = request.transfer_key();
    let result =
        filter_from_info::<T>(info).map_or(Err(CloudErrorKind::ProviderNotRunning), |filter| {
            filter.delete(
                request,
                ticket::Delete::new(connection_key, transfer_key),
                info::Delete((*params).Anonymous.Delete),
            )
        });
    if let Err(error) = result {
        if let Err(failure) = command::Delete::fail(connection_key, transfer_key, error) {
            log::error!("failed to report delete error to filter: {:?}", failure);
        }
    }
}

pub unsafe extern "system" fn notify_delete_completion<T: SyncFilter + 'static>(
    info: *const CF_CALLBACK_INFO,
    params: *const CF_CALLBACK_PARAMETERS,
) {
    if let Some(filter) = filter_from_info::<T>(info) {
        filter.deleted(
            Request::new(*info),
            info::Deleted((*params).Anonymous.DeleteCompletion),
        );
    }
}

pub unsafe extern "system" fn notify_rename<T: SyncFilter + 'static>(
    info: *const CF_CALLBACK_INFO,
    params: *const CF_CALLBACK_PARAMETERS,
) {
    let request = Request::new(*info);
    let connection_key = request.connection_key();
    let transfer_key = request.transfer_key();
    let result =
        filter_from_info::<T>(info).map_or(Err(CloudErrorKind::ProviderNotRunning), |filter| {
            let info = info::Rename((*params).Anonymous.Rename, request.volume_letter());
            filter.rename(
                request,
                ticket::Rename::new(connection_key, transfer_key),
                info,
            )
        });
    if let Err(error) = result {
        if let Err(failure) = command::Rename::fail(connection_key, transfer_key, error) {
            log::error!("failed to report rename error to filter: {:?}", failure);
        }
    }
}

pub unsafe extern "system" fn notify_rename_completion<T: SyncFilter + 'static>(
    info: *const CF_CALLBACK_INFO,
    params: *const CF_CALLBACK_PARAMETERS,
) {
    if let Some(filter) = filter_from_info::<T>(info) {
        let request = Request::new(*info);
        let info = info::Renamed(
            (*params).Anonymous.RenameCompletion,
            request.volume_letter(),
        );
        filter.renamed(request, info);
    }
}

unsafe fn filter_from_info<T: SyncFilter + 'static>(
    info: *const CF_CALLBACK_INFO,
) -> Option<Arc<T>> {
    // SAFETY: Native code supplies valid callback info and the Arc-owned Weak.
    unsafe { (*info).CallbackContext.cast::<Weak<T>>().as_ref()? }.upgrade()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CResult;

    struct TestFilter;

    impl SyncFilter for TestFilter {
        fn fetch_data(&self, _: Request, _: ticket::FetchData, _: info::FetchData) -> CResult<()> {
            Ok(())
        }
    }

    #[test]
    fn callback_context_is_borrowed_across_concurrent_callbacks() {
        let filter = Arc::new(TestFilter);
        let context = Arc::new(Arc::downgrade(&filter));
        let info = CF_CALLBACK_INFO {
            CallbackContext: Arc::as_ptr(&context).cast_mut().cast(),
            ..Default::default()
        };
        let context_owner = context;
        std::thread::scope(|scope| {
            for _ in 0..4 {
                let context = &context_owner;
                scope.spawn(move || {
                    let info = CF_CALLBACK_INFO {
                        CallbackContext: Arc::as_ptr(context).cast_mut().cast(),
                        ..Default::default()
                    };
                    for _ in 0..100 {
                        assert!(unsafe { filter_from_info::<TestFilter>(&info) }.is_some());
                    }
                });
            }
        });
        assert!(unsafe { filter_from_info::<TestFilter>(&info) }.is_some());
        assert_eq!(Arc::weak_count(&filter), 1);
        drop(filter);
        assert!(unsafe { filter_from_info::<TestFilter>(&info) }.is_none());
    }

    #[test]
    fn failure_covers_requested_bytes_on_page_boundaries_or_eof() {
        assert_eq!(failure_range(4100, 4096, 16384), 4096..12288);
        assert_eq!(failure_range(4096, 5, 4101), 4096..4101);
        assert_eq!(failure_range(4096, -1, 10001), 4096..10001);
    }
}

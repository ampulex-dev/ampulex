//! Running as a service of Windows. The service manager starts the program,
//! calls it on a thread of its own and tells it when to stop.

use std::{
    ffi::c_void,
    io,
    ptr::null_mut,
    sync::{
        Mutex, PoisonError,
        atomic::{AtomicPtr, Ordering},
    },
};
use tokio::sync::Notify;
use windows_sys::Win32::{
    Foundation::{ERROR_CALL_NOT_IMPLEMENTED, ERROR_SERVICE_SPECIFIC_ERROR, NO_ERROR},
    System::Services::{
        RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
        SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING,
        SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
        SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
    },
};

type Work = Box<dyn FnOnce() -> Result<(), String> + Send>;

/// What the service does, until the service manager calls for it.
static WORK: Mutex<Option<Work>> = Mutex::new(None);
/// Where to report the state; null while this process is no service.
static REPORT_TO: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
static STOP: Notify = Notify::const_new();

/// How long the service manager waits for the next report while the service
/// starts or stops.
const PATIENCE_MS: u32 = 30_000;

/// What to tell the service manager about a state.
fn status(state: u32, is_failed: bool) -> SERVICE_STATUS {
    let is_pending = [SERVICE_START_PENDING, SERVICE_STOP_PENDING].contains(&state);
    SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        // Nobody listens for a stop before the start is over.
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN
        } else {
            0
        },
        dwWin32ExitCode: if is_failed { ERROR_SERVICE_SPECIFIC_ERROR } else { NO_ERROR },
        dwServiceSpecificExitCode: is_failed.into(),
        dwCheckPoint: 0,
        dwWaitHint: if is_pending { PATIENCE_MS } else { 0 },
    }
}

fn report(state: u32, is_failed: bool) {
    let handle = REPORT_TO.load(Ordering::Acquire);
    if !handle.is_null() {
        // SAFETY: the handle came from the service manager and needs no closing.
        unsafe { SetServiceStatus(handle, &status(state, is_failed)) };
    }
}

unsafe extern "system" fn on_control(control: u32, _: u32, _: *mut c_void, _: *mut c_void) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            report(SERVICE_STOP_PENDING, false);
            STOP.notify_one();
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(_: u32, _: *mut *mut u16) {
    // The name counts only where several services share a process.
    // SAFETY: the name ends with a zero, and the handler lives as long as the process.
    let handle = unsafe { RegisterServiceCtrlHandlerExW([0].as_ptr(), Some(on_control), null_mut()) };
    REPORT_TO.store(handle, Ordering::Release);
    report(SERVICE_START_PENDING, false);
    let work = WORK.lock().unwrap_or_else(PoisonError::into_inner).take();
    let result = work.map_or(Ok(()), |work| work());
    if let Err(error) = &result {
        eprintln!("ampulexd: {error}");
    }
    // The process may end as soon as this is reported.
    report(SERVICE_STOPPED, result.is_err());
}

/// Runs `work` as the service that this process was started for. Fails when the
/// service manager did not start it.
pub fn run(work: impl FnOnce() -> Result<(), String> + Send + 'static) -> io::Result<()> {
    *WORK.lock().unwrap_or_else(PoisonError::into_inner) = Some(Box::new(work));
    let mut name = [0u16];
    let end = SERVICE_TABLE_ENTRYW { lpServiceName: null_mut(), lpServiceProc: None };
    let table =
        [SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) }, end];
    // SAFETY: the table ends with an empty entry, and it and the name outlive
    // the call, which returns after the service has stopped.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Tells the service manager that the start is over. Does nothing in a process
/// that is no service.
pub fn started() {
    report(SERVICE_RUNNING, false);
}

/// Waits until the service manager asks to stop, which it never does in a
/// process that is no service.
pub async fn stop_requested() {
    STOP.notified().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failure_and_the_time_it_takes_are_reported() {
        let running = status(SERVICE_RUNNING, false);
        assert_eq!(running.dwControlsAccepted, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN);
        assert_eq!((running.dwWin32ExitCode, running.dwWaitHint), (NO_ERROR, 0));
        let starting = status(SERVICE_START_PENDING, false);
        assert_eq!((starting.dwControlsAccepted, starting.dwWaitHint), (0, PATIENCE_MS));
        let failed = status(SERVICE_STOPPED, true);
        assert_eq!(
            (failed.dwWin32ExitCode, failed.dwServiceSpecificExitCode),
            (ERROR_SERVICE_SPECIFIC_ERROR, 1)
        );
    }

    #[test]
    fn only_the_service_manager_can_start_a_service() {
        const ERROR_FAILED_SERVICE_CONTROLLER_CONNECT: i32 = 1063;
        let error = run(|| Ok(())).unwrap_err();
        assert_eq!(error.raw_os_error(), Some(ERROR_FAILED_SERVICE_CONTROLLER_CONNECT), "{error}");
        started();
    }
}

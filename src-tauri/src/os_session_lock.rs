//! Tells the window when the computer locks, is about to sleep, or wakes up.
//!
//! Only a signal leaves this module: the decision to lock, and the setting that turns it off,
//! stay with the page (src/features/security/osLock.ts). No vault value ever reaches Rust.

use std::time::Duration;

/// The event the page listens for.
pub const EVENT: &str = "os-session-lock";

/// How often the session state is read. One call is a few microseconds.
pub const POLL: Duration = Duration::from_secs(1);

/// A gap this much longer than POLL between two reads means the machine was asleep.
pub const SLEEP_GAP: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    Locked,
    Resumed,
}

impl Signal {
    pub fn reason(self) -> &'static str {
        match self {
            Signal::Locked => "locked",
            Signal::Resumed => "resumed",
        }
    }
}

#[cfg(windows)]
mod power_notification {
    use std::{
        sync::{
            atomic::{AtomicU32, Ordering},
            mpsc, Arc, Mutex,
        },
        time::Duration,
    };
    use tauri::{AppHandle, Emitter, Manager};
    use windows_sys::Win32::{
        Foundation::ERROR_SUCCESS,
        System::Power::{
            RegisterSuspendResumeNotification, UnregisterSuspendResumeNotification,
            DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS,
        },
        UI::WindowsAndMessaging::{DEVICE_NOTIFY_CALLBACK, PBT_APMSUSPEND},
    };

    type SuspendHandler = dyn Fn() + Send + Sync;
    // The process has one registration. Keep the handler alive while Windows calls it,
    // including when application exit races with a callback.
    static HANDLER: Mutex<Option<Arc<SuspendHandler>>> = Mutex::new(None);

    const SUSPEND_EVENT: &str = "os-session-suspending";
    const ACK_TIMEOUT: Duration = Duration::from_millis(1500);

    #[derive(Default)]
    pub struct SuspendAcknowledgement {
        next_id: AtomicU32,
        pending: Mutex<Option<(u32, mpsc::Sender<()>)>>,
    }

    impl SuspendAcknowledgement {
        fn wait(&self, notify: impl FnOnce(u32) -> bool) -> bool {
            let id = self.next_id.fetch_add(1, Ordering::Relaxed).wrapping_add(1);
            let (sender, receiver) = mpsc::channel();
            let Ok(mut pending) = self.pending.lock() else {
                return false;
            };
            if pending.is_some() {
                return false;
            }
            *pending = Some((id, sender));
            drop(pending);

            let acknowledged = notify(id) && receiver.recv_timeout(ACK_TIMEOUT).is_ok();
            if let Ok(mut pending) = self.pending.lock() {
                if pending.as_ref().is_some_and(|(current, _)| *current == id) {
                    pending.take();
                }
            }
            acknowledged
        }

        pub(super) fn acknowledge(&self, id: u32) {
            if let Ok(mut pending) = self.pending.lock() {
                if pending.as_ref().is_some_and(|(current, _)| *current == id) {
                    if let Some((_, sender)) = pending.take() {
                        let _ = sender.send(());
                    }
                }
            }
        }
    }

    struct CallbackParameters(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS);

    // SAFETY: the context is always null and the callback is a static function.
    // Windows reads the parameters at their stable heap address.
    unsafe impl Send for CallbackParameters {}

    pub struct SuspendRegistration {
        registration: Mutex<Option<(isize, Box<CallbackParameters>)>>,
    }

    impl SuspendRegistration {
        fn register(handler: impl Fn() + Send + Sync + 'static) -> std::io::Result<Self> {
            {
                let mut callback = HANDLER
                    .lock()
                    .map_err(|_| std::io::Error::other("Suspend handler unavailable"))?;
                if callback.is_some() {
                    return Err(std::io::Error::other("Suspend handler already registered"));
                }
                *callback = Some(Arc::new(handler));
            }

            let mut parameters = Box::new(CallbackParameters(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
                Callback: Some(on_power_event),
                Context: std::ptr::null_mut(),
            }));
            let registration = unsafe {
                RegisterSuspendResumeNotification(
                    std::ptr::addr_of_mut!(parameters.0).cast(),
                    DEVICE_NOTIFY_CALLBACK,
                )
            };
            if registration == 0 {
                let error = std::io::Error::last_os_error();
                if let Ok(mut handler) = HANDLER.lock() {
                    handler.take();
                }
                return Err(error);
            }
            Ok(Self {
                registration: Mutex::new(Some((registration, parameters))),
            })
        }

        pub fn stop(&self) {
            let mut registration = self
                .registration
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some((handle, parameters)) = registration.take() {
                if let Ok(mut handler) = HANDLER.lock() {
                    handler.take();
                }
                if unsafe { UnregisterSuspendResumeNotification(handle) } == 0 {
                    // Windows may still hold the pointer if unregistration failed.
                    Box::leak(parameters);
                }
            }
        }
    }

    impl Drop for SuspendRegistration {
        fn drop(&mut self) {
            self.stop();
        }
    }

    pub fn start(app: AppHandle) -> std::io::Result<SuspendRegistration> {
        SuspendRegistration::register(move || {
            let acknowledgement = app.state::<SuspendAcknowledgement>();
            let acknowledged =
                acknowledgement.wait(|id| app.emit_to("main", SUSPEND_EVENT, id).is_ok());
            if !acknowledged {
                crate::desktop_log::note("vault lock was not acknowledged before Windows suspend");
            }
        })
    }

    unsafe extern "system" fn on_power_event(
        _context: *const std::ffi::c_void,
        event: u32,
        _setting: *const std::ffi::c_void,
    ) -> u32 {
        if event == PBT_APMSUSPEND {
            let handler = HANDLER.lock().ok().and_then(|callback| callback.clone());
            if let Some(handler) = handler {
                handler();
            }
        }
        ERROR_SUCCESS
    }

    #[test]
    fn windows_accepts_the_callback_and_only_suspend_calls_it() {
        use windows_sys::Win32::UI::WindowsAndMessaging::PBT_APMRESUMEAUTOMATIC;

        let calls = Arc::new(AtomicU32::new(0));
        let observed = calls.clone();
        let registration = SuspendRegistration::register(move || {
            observed.fetch_add(1, Ordering::Relaxed);
        })
        .unwrap();
        unsafe { on_power_event(std::ptr::null(), PBT_APMRESUMEAUTOMATIC, std::ptr::null()) };
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        unsafe { on_power_event(std::ptr::null(), PBT_APMSUSPEND, std::ptr::null()) };
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        registration.stop();
        unsafe { on_power_event(std::ptr::null(), PBT_APMSUSPEND, std::ptr::null()) };
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn suspend_waits_for_the_matching_acknowledgement() {
        let acknowledgement = SuspendAcknowledgement::default();
        std::thread::scope(|scope| {
            let (notify, notified) = mpsc::channel();
            let (finish, finished) = mpsc::channel();
            let acknowledgement = &acknowledgement;
            scope.spawn(move || {
                let result = acknowledgement.wait(|id| notify.send(id).is_ok());
                let _ = finish.send(result);
            });
            let id = notified.recv_timeout(Duration::from_secs(1)).unwrap();
            acknowledgement.acknowledge(id.wrapping_add(1));
            assert_eq!(
                finished.recv_timeout(Duration::from_millis(35)),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            acknowledgement.acknowledge(id);
            assert_eq!(finished.recv_timeout(Duration::from_secs(1)), Ok(true));
        });
    }

    #[test]
    fn suspend_returns_after_the_timeout_without_an_acknowledgement() {
        let acknowledgement = SuspendAcknowledgement::default();
        let started = std::time::Instant::now();
        assert!(!acknowledgement.wait(|_| true));
        assert_eq!(ACK_TIMEOUT, Duration::from_millis(1500));
        assert!(started.elapsed() >= ACK_TIMEOUT);
        assert!(started.elapsed() < ACK_TIMEOUT + Duration::from_secs(1));
        assert!(acknowledgement.pending.lock().unwrap().is_none());
    }
}

#[cfg(windows)]
pub use power_notification::{
    start as start_suspend_notifications, SuspendAcknowledgement, SuspendRegistration,
};

#[cfg(windows)]
#[tauri::command]
pub async fn acknowledge_suspend(window: tauri::WebviewWindow, id: u32) -> Result<(), String> {
    use tauri::Manager;

    if window.label() != "main" {
        return Err("SUSPEND_ACK_WINDOW_INVALID".into());
    }
    window.state::<SuspendAcknowledgement>().acknowledge(id);
    Ok(())
}

/// One step of the watcher. `was_locked` is the last state read (None before the first read or
/// after a failed read), `locked` the state read now, `gap` the time since the previous step.
/// Locking is signalled on the change to locked, not every second while it stays locked.
pub fn step(was_locked: Option<bool>, locked: Option<bool>, gap: Duration) -> Option<Signal> {
    if gap >= SLEEP_GAP {
        return Some(Signal::Resumed);
    }
    match (was_locked, locked) {
        (Some(false), Some(true)) => Some(Signal::Locked),
        // Started while the computer was already locked (autostart before sign-in finished).
        (None, Some(true)) => Some(Signal::Locked),
        _ => None,
    }
}

/// Whether the current Windows session is locked. None when the OS does not say.
#[cfg(windows)]
pub fn session_locked() -> Option<bool> {
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSFreeMemory, WTSQuerySessionInformationW, WTSSessionInfoEx, WTSINFOEXW,
        WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTS_SESSIONSTATE_LOCK,
        WTS_SESSIONSTATE_UNLOCK,
    };
    let mut buffer: windows_sys::core::PWSTR = std::ptr::null_mut();
    let mut bytes = 0u32;
    // SAFETY: the out pointers are valid locals; the buffer is freed with WTSFreeMemory below.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut buffer,
            &mut bytes,
        )
    };
    if ok == 0 || buffer.is_null() {
        return None;
    }
    let flags = if (bytes as usize) >= std::mem::size_of::<WTSINFOEXW>() {
        // SAFETY: the OS returned at least one WTSINFOEXW; level 1 is the only level defined.
        let info = unsafe { &*(buffer as *const WTSINFOEXW) };
        (info.Level == 1).then(|| unsafe { info.Data.WTSInfoExLevel1.SessionFlags })
    } else {
        None
    };
    // SAFETY: buffer came from WTSQuerySessionInformationW.
    unsafe { WTSFreeMemory(buffer.cast()) };
    match flags.map(|value| value as u32) {
        Some(WTS_SESSIONSTATE_LOCK) => Some(true),
        Some(WTS_SESSIONSTATE_UNLOCK) => Some(false),
        _ => None,
    }
}

#[cfg(not(windows))]
pub fn session_locked() -> Option<bool> {
    None
}

/// Starts the watcher thread. `send` gets each signal; it runs on the watcher thread.
pub fn start<F>(send: F)
where
    F: Fn(Signal) + Send + 'static,
{
    let spawned = std::thread::Builder::new()
        .name("key-vault-os-lock".into())
        .spawn(move || {
            let mut was_locked: Option<bool> = None;
            let mut last = std::time::Instant::now();
            loop {
                std::thread::sleep(POLL);
                let now = std::time::Instant::now();
                let locked = session_locked();
                if let Some(signal) = step(was_locked, locked, now - last) {
                    send(signal);
                }
                was_locked = locked;
                last = now;
            }
        });
    if let Err(error) = spawned {
        crate::desktop_log::note(&format!("session lock is not watched: {error}"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TICK: Duration = Duration::from_secs(1);

    #[test]
    fn locking_the_computer_signals_once_not_every_second_it_stays_locked() {
        assert_eq!(step(Some(false), Some(true), TICK), Some(Signal::Locked));
        assert_eq!(step(Some(true), Some(true), TICK), None);
        assert_eq!(step(Some(true), Some(false), TICK), None);
        assert_eq!(step(Some(false), Some(false), TICK), None);
    }

    #[test]
    fn starting_on_a_locked_computer_locks_but_a_failed_read_does_not() {
        assert_eq!(step(None, Some(true), TICK), Some(Signal::Locked));
        assert_eq!(step(None, Some(false), TICK), None);
        assert_eq!(step(Some(false), None, TICK), None);
        assert_eq!(step(None, None, TICK), None);
    }

    #[test]
    fn a_long_gap_between_reads_is_a_wake_from_sleep() {
        assert_eq!(
            step(Some(false), Some(false), SLEEP_GAP),
            Some(Signal::Resumed)
        );
        assert_eq!(step(Some(false), Some(false), SLEEP_GAP - TICK), None);
    }

    #[cfg(windows)]
    #[test]
    fn the_real_session_state_can_be_read() {
        // Locked or not depends on the machine right now; what matters is that Windows answers.
        assert!(session_locked().is_some());
    }
}

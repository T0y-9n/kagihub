//! One desktop window per Windows logon.
//!
//! A second desktop used to start next to the first: a second tray icon, and when one of them
//! ended the other (and the broker) stayed behind (2026-12-11/12). Only the code that builds the
//! window takes part; native messaging, the CLI and askpass never reach `acquire`.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_ALREADY_EXISTS, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::System::Threading::{
    CreateEventW, CreateMutexW, ResetEvent, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{AllowSetForegroundWindow, ASFW_ANY};

/// SYSTEM, administrators and whoever is logged on here may open the names, from medium integrity
/// up: a desktop started as administrator must be found by one that was not.
const ACCESS: &str = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;IU)S:(ML;;NW;;;ME)";
/// How often a second desktop looks whether the running one has let go.
const RETRY: Duration = Duration::from_millis(100);

pub enum Instance {
    /// This process is the desktop.
    First(First),
    /// A desktop already runs in this logon.
    Second(Second),
}

/// How a second desktop's start ends.
pub enum HandOver {
    /// The running desktop answered and shows its window.
    Shown,
    /// The running desktop ended meanwhile; this process is the desktop now.
    TookOver(First),
    /// A desktop runs but did not answer.
    NoAnswer,
}

pub struct First {
    /// Held for as long as this desktop is the one; closing it lets the next one start.
    mutex: Mutex<Option<OwnedHandle>>,
    event: OwnedHandle,
    shown: OwnedHandle,
    /// Set by `release`, so this desktop stops taking notices meant for the next one.
    ended: OwnedHandle,
}

pub struct Second {
    scope: String,
    /// None when this user may not open the running desktop's objects: it cannot be told.
    signals: Option<(OwnedHandle, OwnedHandle)>,
}

/// The name part that keeps a desktop on an isolated test port from meeting the real one.
pub fn scope_for_port(port: u16) -> String {
    format!("p{port}")
}

fn wide(name: &str) -> Vec<u16> {
    name.encode_utf16().chain(std::iter::once(0)).collect()
}

fn owned(handle: *mut std::ffi::c_void) -> io::Result<OwnedHandle> {
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

/// The mutex and whether it existed, then the "show" and "shown" events.
fn open_names(scope: &str) -> io::Result<(OwnedHandle, bool, OwnedHandle, OwnedHandle)> {
    let mut descriptor = std::ptr::null_mut();
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(ACCESS).as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            std::ptr::null_mut(),
        )
    };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    let event = |suffix: &str| {
        let name = wide(&format!(r"Local\KeyVault.Desktop.{scope}.{suffix}"));
        owned(unsafe { CreateEventW(&attributes, 0, 0, name.as_ptr()) })
    };
    let opened = (|| {
        let name = wide(&format!(r"Local\KeyVault.Desktop.{scope}"));
        let mutex = unsafe { CreateMutexW(&attributes, 0, name.as_ptr()) };
        // Read at once: the next call overwrites it.
        let existed = unsafe { GetLastError() } == ERROR_ALREADY_EXISTS;
        Ok((owned(mutex)?, existed, event("Show")?, event("Shown")?))
    })();
    unsafe { LocalFree(descriptor) };
    opened
}

/// `Local\` names belong to one logon session, so another user's desktop never counts.
pub fn acquire(scope: &str) -> io::Result<Instance> {
    let second = |signals| {
        Ok(Instance::Second(Second {
            scope: scope.to_owned(),
            signals,
        }))
    };
    match open_names(scope) {
        Ok((_, true, event, shown)) => second(Some((event, shown))),
        Ok((mutex, false, event, shown)) => Ok(Instance::First(First {
            mutex: Mutex::new(Some(mutex)),
            event,
            shown,
            ended: owned(unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) })?,
        })),
        // The names exist and belong to a desktop this user may not open: one is running.
        Err(error) if error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32) => second(None),
        Err(error) => Err(error),
    }
}

impl First {
    /// Waits until a second desktop reports itself. False after `limit`, or once released.
    pub fn wait_for_second(&self, limit: Duration) -> bool {
        let millis = u32::try_from(limit.as_millis()).unwrap_or(u32::MAX - 1);
        // `ended` comes first: the OS reports the lowest index when both are set.
        let handles = [self.ended.as_raw_handle(), self.event.as_raw_handle()];
        let answer = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, millis) };
        answer == WAIT_OBJECT_0 + 1
    }

    /// Answers the second desktop that asked: this one is alive and shows its window.
    pub fn acknowledge(&self) {
        unsafe { SetEvent(self.shown.as_raw_handle()) };
    }

    pub fn released(&self) -> bool {
        unsafe { WaitForSingleObject(self.ended.as_raw_handle(), 0) == WAIT_OBJECT_0 }
    }

    /// Lets the next desktop start. Called as soon as the broker is stopped on exit.
    pub fn release(&self) {
        unsafe { SetEvent(self.ended.as_raw_handle()) };
        self.mutex
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
    }
}

impl Second {
    /// Ends this start: asks the running desktop for its window (`ask`), or takes its place when
    /// it turns out to be ending. Without the wait a desktop started while the old one was ending
    /// told the dying one and ended too, and no Key-Vault was left.
    pub fn hand_over(self, ask: bool, limit: Duration) -> HandOver {
        let deadline = Instant::now() + limit;
        if let Some((_, shown)) = &self.signals {
            // An answer nobody waited for must not count as this one's.
            unsafe { ResetEvent(shown.as_raw_handle()) };
        }
        if ask {
            let _ = self.notify_first();
        }
        loop {
            match &self.signals {
                Some((_, shown)) if ask => {
                    let millis = RETRY.as_millis() as u32;
                    if unsafe { WaitForSingleObject(shown.as_raw_handle(), millis) } == WAIT_OBJECT_0 {
                        return HandOver::Shown;
                    }
                }
                _ => std::thread::sleep(RETRY),
            }
            if let Ok(Instance::First(first)) = acquire(&self.scope) {
                return HandOver::TookOver(first);
            }
            if Instant::now() >= deadline {
                return HandOver::NoAnswer;
            }
        }
    }

    /// Tells the running desktop to bring its window forward, and lets it: Windows keeps a
    /// background process from taking the foreground unless the process the user started allows it.
    pub fn notify_first(&self) -> io::Result<()> {
        let Some((event, _)) = &self.signals else {
            return Err(io::Error::from_raw_os_error(ERROR_ACCESS_DENIED as i32));
        };
        unsafe { AllowSetForegroundWindow(ASFW_ANY) };
        if unsafe { SetEvent(event.as_raw_handle()) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    use std::time::Instant;

    fn unique_scope(label: &str) -> String {
        format!("test-{label}-{}-{}", std::process::id(), rand::random::<u32>())
    }

    fn first(instance: io::Result<Instance>) -> First {
        match instance.expect("acquire") {
            Instance::First(first) => first,
            Instance::Second(_) => panic!("expected to be the first desktop"),
        }
    }

    #[test]
    fn a_second_desktop_in_the_same_logon_is_refused_and_tells_the_first() {
        let scope = unique_scope("same");
        let running = first(acquire(&scope));
        let Instance::Second(second) = acquire(&scope).expect("acquire") else {
            panic!("the second desktop was allowed to start");
        };
        second.notify_first().expect("notify");
        assert!(running.wait_for_second(Duration::from_secs(5)), "the first desktop heard nothing");
    }

    #[test]
    fn nobody_is_told_when_nobody_asked() {
        let scope = unique_scope("quiet");
        let running = first(acquire(&scope));
        assert!(!running.wait_for_second(Duration::from_millis(200)));
    }

    #[test]
    fn releasing_lets_the_next_desktop_start_at_once() {
        let scope = unique_scope("release");
        let running = first(acquire(&scope));
        assert!(matches!(acquire(&scope).expect("acquire"), Instance::Second(_)));
        running.release();
        let _next = first(acquire(&scope));
    }

    #[test]
    fn a_desktop_on_another_port_does_not_meet_this_one() {
        let _real = first(acquire(&scope_for_port(47342)));
        let _test = first(acquire(&scope_for_port(47341)));
    }

    /// Runs in a separate process (see the next test); does nothing when run on its own.
    #[test]
    #[ignore = "driven by the next test"]
    fn second_process_child() {
        let (Some(scope), Some(out)) = (
            std::env::var_os("KV_TEST_INSTANCE_SCOPE"),
            std::env::var_os("KV_TEST_INSTANCE_OUT"),
        ) else {
            return;
        };
        let scope = scope.to_string_lossy().into_owned();
        let answer = match acquire(&scope).expect("acquire") {
            Instance::First(_) => "first",
            Instance::Second(second) => {
                second.notify_first().expect("notify");
                "second"
            }
        };
        std::fs::write(out, answer).expect("write answer");
    }

    #[test]
    fn a_second_process_is_refused_and_tells_the_first() {
        let scope = unique_scope("process");
        let running = first(acquire(&scope));
        let out = std::env::temp_dir().join(format!("{scope}.answer"));
        let status = Command::new(std::env::current_exe().expect("test exe"))
            .args([
                "--exact",
                "single_instance::tests::second_process_child",
                "--ignored",
                "--test-threads=1",
            ])
            .env("KV_TEST_INSTANCE_SCOPE", &scope)
            .env("KV_TEST_INSTANCE_OUT", &out)
            .status()
            .expect("run the second process");
        assert!(status.success());
        let started = Instant::now();
        let answer = std::fs::read_to_string(&out).unwrap_or_default();
        let _ = std::fs::remove_file(&out);
        assert_eq!(answer, "second", "the second process was allowed to start");
        assert!(running.wait_for_second(Duration::from_secs(5)), "the first desktop heard nothing");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// A mutex only SYSTEM may open: what a desktop without administrator rights meets when the
    /// running one was started as administrator.
    fn mutex_this_user_may_not_open(scope: &str) -> OwnedHandle {
        use windows_sys::Win32::Security::Authorization::{
            ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
        };
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        let mut descriptor = std::ptr::null_mut();
        let converted = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide("D:(A;;GA;;;SY)").as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            )
        };
        assert_ne!(converted, 0);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let name = wide(&format!(r"Local\KeyVault.Desktop.{scope}"));
        let mutex = unsafe { CreateMutexW(&attributes, 0, name.as_ptr()) };
        unsafe { windows_sys::Win32::Foundation::LocalFree(descriptor) };
        assert!(!mutex.is_null());
        unsafe { OwnedHandle::from_raw_handle(mutex) }
    }

    /// Who may open the object, and from which integrity level, as the OS reports it.
    fn access_of(handle: &OwnedHandle) -> String {
        use windows_sys::Win32::Security::Authorization::{
            ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo,
            SDDL_REVISION_1, SE_KERNEL_OBJECT,
        };
        use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, LABEL_SECURITY_INFORMATION};
        let parts = DACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION;
        let mut descriptor = std::ptr::null_mut();
        let mut text = std::ptr::null_mut();
        unsafe {
            let answer = GetSecurityInfo(
                handle.as_raw_handle(),
                SE_KERNEL_OBJECT,
                parts,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut descriptor,
            );
            assert_eq!(answer, 0, "read the security of the object");
            let converted = ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor,
                SDDL_REVISION_1,
                parts,
                &mut text,
                std::ptr::null_mut(),
            );
            assert_ne!(converted, 0);
            let length = (0..).take_while(|&at| *text.add(at) != 0).count();
            let answer = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
            windows_sys::Win32::Foundation::LocalFree(text.cast());
            windows_sys::Win32::Foundation::LocalFree(descriptor);
            answer
        }
    }

    fn second(scope: &str) -> Second {
        match acquire(scope).expect("acquire") {
            Instance::Second(second) => second,
            Instance::First(_) => panic!("expected to be the second desktop"),
        }
    }

    #[test]
    fn a_running_desktop_this_user_may_not_open_still_counts_as_running() {
        let scope = unique_scope("denied");
        let _elevated = mutex_this_user_may_not_open(&scope);
        match acquire(&scope) {
            Ok(Instance::Second(second)) => {
                let answer = second.hand_over(true, Duration::from_millis(300));
                assert!(matches!(answer, HandOver::NoAnswer), "nobody could have answered");
            }
            Ok(Instance::First(_)) => panic!("a second desktop was allowed to start"),
            Err(error) => panic!("the running desktop was not recognized: {error}"),
        }
    }

    #[test]
    fn a_desktop_started_as_administrator_can_be_reached_by_one_that_was_not() {
        let running = first(acquire(&unique_scope("access")));
        let mutex = running.mutex.lock().unwrap();
        for access in [access_of(mutex.as_ref().unwrap()), access_of(&running.event)] {
            assert!(access.contains(";;;IU)"), "{access}");
            assert!(access.contains("(ML;;NW;;;ME)"), "{access}");
        }
    }

    #[test]
    fn a_desktop_that_meets_one_that_is_ending_takes_its_place() {
        let scope = unique_scope("ending");
        let ending = first(acquire(&scope));
        let second = second(&scope);
        let waiting = std::thread::spawn(move || second.hand_over(true, Duration::from_secs(10)));
        // It heard the second one, but it is already ending: it never answers, it only lets go.
        assert!(ending.wait_for_second(Duration::from_secs(5)));
        ending.release();
        assert!(
            matches!(waiting.join().expect("second desktop"), HandOver::TookOver(_)),
            "the second desktop ended with the ending one: no KagiHub would be left"
        );
    }

    #[test]
    fn a_hidden_desktop_that_meets_one_that_is_ending_takes_its_place_too() {
        let scope = unique_scope("ending-hidden");
        let ending = first(acquire(&scope));
        let second = second(&scope);
        let waiting = std::thread::spawn(move || second.hand_over(false, Duration::from_secs(10)));
        std::thread::sleep(Duration::from_millis(300));
        ending.release();
        assert!(matches!(waiting.join().expect("second desktop"), HandOver::TookOver(_)));
    }

    #[test]
    fn a_running_desktop_that_answers_ends_the_second_one() {
        let scope = unique_scope("answer");
        let running = first(acquire(&scope));
        let second = second(&scope);
        let waiting = std::thread::spawn(move || second.hand_over(true, Duration::from_secs(10)));
        assert!(running.wait_for_second(Duration::from_secs(5)));
        running.acknowledge();
        assert!(matches!(waiting.join().expect("second desktop"), HandOver::Shown));
    }

    #[test]
    fn a_hidden_second_desktop_asks_for_no_window() {
        let scope = unique_scope("hidden");
        let running = first(acquire(&scope));
        let answer = second(&scope).hand_over(false, Duration::from_millis(300));
        assert!(matches!(answer, HandOver::NoAnswer));
        assert!(!running.wait_for_second(Duration::from_millis(100)));
    }

    #[test]
    fn a_released_desktop_leaves_the_notice_to_the_next_one() {
        let scope = unique_scope("handed-on");
        let old = first(acquire(&scope));
        old.release();
        let next = first(acquire(&scope));
        second(&scope).notify_first().expect("notify");
        assert!(!old.wait_for_second(Duration::from_millis(200)), "the ended desktop took the notice");
        assert!(next.wait_for_second(Duration::from_secs(5)), "the running desktop heard nothing");
    }
}

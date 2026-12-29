//! When each stage of one launch happened, so a slow white window can be read instead of guessed.
//!
//! The desktop marks its own stages (start of `run`, each step of Tauri's setup, page load start and
//! finish); the page sends its navigation timing and the moment it knew whether a vault exists. One
//! line per launch goes to `startup-timing.log` in the app's local data folder, newest last, and only
//! the last few launches are kept. Times, plus the file name of the process that started this one and
//! the names of its switches: no item, value, path, argument value or other vault data.
//! The 2026-12-02 investigation could only reconstruct a launch from process creation times and the
//! WebView2 leveldb LOG, which left four seconds unexplained.

use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use tauri::{AppHandle, Manager};

const LOG_FILE: &str = "startup-timing.log";
const KEPT_LAUNCHES: usize = 30;
/// A page mark is a short ASCII name; anything else is dropped rather than written.
const MAX_MARK_NAME: usize = 40;
const MAX_PAGE_MARKS: usize = 24;
const MAX_FLAGS: usize = 8;

struct Launch {
    marks: Vec<(&'static str, SystemTime)>,
    reported: bool,
}

static LAUNCH: Mutex<Launch> = Mutex::new(Launch { marks: Vec::new(), reported: false });

/// Records that `stage` happened now. The first mark is the origin the line counts from.
pub fn mark(stage: &'static str) {
    let mut launch = LAUNCH.lock().unwrap_or_else(|error| error.into_inner());
    launch.marks.push((stage, SystemTime::now()));
}

fn epoch_ms(time: SystemTime) -> f64 {
    time.duration_since(UNIX_EPOCH).map(|elapsed| elapsed.as_secs_f64() * 1000.0).unwrap_or(0.0)
}

fn valid_page_mark(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_MARK_NAME
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.')
}

/// One launch as a line: the origin in epoch milliseconds, then every stage as milliseconds after it.
/// Desktop stages come first in the order they happened; page stages carry a `page.` prefix.
/// A file name or switch name short enough and plain enough to write; anything else is not written.
fn plain_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_MARK_NAME
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
}

/// Who started this process, as `parent=<file name> flags=<switch names>`. The 2026-12-06 03:44
/// launch that left a broker on 7341 during a setup could not be traced to its starter afterwards,
/// so each launch now names it. Only the parent's file name (no folder) and the names of switches
/// (no values: `--token=x` is written as `--token`) are kept, never a path or an argument value.
fn launch_origin(parent_exe: Option<&str>, args: &[String]) -> String {
    let parent = parent_exe
        .map(|path| path.rsplit(['\\', '/']).next().unwrap_or(path))
        .filter(|name| plain_name(name))
        .unwrap_or("unknown");
    let flags: Vec<&str> = args
        .iter()
        .skip(1)
        .filter(|arg| arg.starts_with('-'))
        .map(|arg| arg.split('=').next().unwrap_or(arg))
        .filter(|name| plain_name(name))
        .take(MAX_FLAGS)
        .collect();
    format!("parent={parent} flags={}", flags.join(","))
}

static LAUNCHER: OnceLock<String> = OnceLock::new();

/// Names the process that started this one. Called once at the start of `run`, while the parent
/// is most likely still alive.
pub fn record_launcher() {
    let args: Vec<String> = std::env::args().collect();
    let _ = LAUNCHER.set(launch_origin(parent_exe_name().as_deref(), &args));
}

/// The file name of this process's parent, from the process snapshot.
#[cfg(windows)]
fn parent_exe_name() -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
    };
    let own = std::process::id();
    let mut entries: Vec<(u32, u32, String)> = Vec::new();
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut more = Process32FirstW(snapshot, &mut entry) != 0;
        while more {
            let length = entry.szExeFile.iter().position(|unit| *unit == 0).unwrap_or(entry.szExeFile.len());
            entries.push((
                entry.th32ProcessID,
                entry.th32ParentProcessID,
                String::from_utf16_lossy(&entry.szExeFile[..length]),
            ));
            more = Process32NextW(snapshot, &mut entry) != 0;
        }
        CloseHandle(snapshot);
    }
    let parent = entries.iter().find(|(pid, _, _)| *pid == own)?.1;
    entries.into_iter().find(|(pid, _, _)| *pid == parent).map(|(_, _, name)| name)
}

#[cfg(not(windows))]
fn parent_exe_name() -> Option<String> {
    None
}

fn format_line(desktop: &[(&str, SystemTime)], page: &[(String, f64)], launcher: &str) -> Option<String> {
    let origin = epoch_ms(desktop.first()?.1);
    let mut line = format!("origin_epoch_ms={origin:.0}");
    if !launcher.is_empty() {
        line.push(' ');
        line.push_str(launcher);
    }
    for (stage, time) in desktop {
        line.push_str(&format!(" {stage}=+{:.0}", epoch_ms(*time) - origin));
    }
    for (name, at) in page.iter().filter(|(name, at)| valid_page_mark(name) && at.is_finite()).take(MAX_PAGE_MARKS) {
        line.push_str(&format!(" page.{name}=+{:.0}", at - origin));
    }
    Some(line)
}

/// Appends `line` and keeps only the newest `keep` lines.
pub(crate) fn append_kept(path: &Path, line: &str, keep: usize) -> std::io::Result<()> {
    let existing = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error),
    };
    let mut lines: Vec<&str> = existing.lines().filter(|text| !text.is_empty()).collect();
    lines.push(line);
    let start = lines.len().saturating_sub(keep);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, lines[start..].join("\n") + "\n")
}

/// The desktop marks of the first report of a process, taken after `wait_for_start` returns, or
/// None for a later report. Since 0.1.42 the broker starts behind the window and the page reports
/// before it is up (0.1.42's first launch: vault_checked +820 ms, no broker_ready in the line), so
/// the marks are taken only once the start has ended.
fn marks_once_started(
    launch: &Mutex<Launch>,
    wait_for_start: impl FnOnce(),
) -> Option<Vec<(&'static str, SystemTime)>> {
    {
        let mut launch = launch.lock().unwrap_or_else(|error| error.into_inner());
        if launch.reported {
            return None;
        }
        launch.reported = true;
    }
    wait_for_start();
    Some(launch.lock().unwrap_or_else(|error| error.into_inner()).marks.clone())
}

/// The page's half of the launch. Only the first report of a process is written; a reload of the
/// page in the same process is not a new launch. Runs off the main thread: it waits for the
/// broker start, which must never freeze the window.
#[tauri::command(async)]
pub fn startup_report(app: AppHandle, page: Vec<(String, f64)>) -> Result<(), String> {
    // Before the broker wait below, which can take seconds.
    crate::first_show::page_ready(&app);
    let Some(desktop) = marks_once_started(&LAUNCH, crate::broker_startup::wait_until_ready) else { return Ok(()) };
    let launcher = LAUNCHER.get().map(String::as_str).unwrap_or("");
    let Some(line) = format_line(&desktop, &page, launcher) else { return Ok(()) };
    let directory = app.path().app_local_data_dir().map_err(|_| "STARTUP_TIMING_UNAVAILABLE".to_string())?;
    append_kept(&directory.join(LOG_FILE), &line, KEPT_LAUNCHES).map_err(|_| "STARTUP_TIMING_UNAVAILABLE".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn a_launch_reads_as_milliseconds_after_the_first_desktop_mark() {
        let origin = UNIX_EPOCH + Duration::from_millis(5_000);
        let desktop = [
            ("run", origin),
            ("setup_start", origin + Duration::from_millis(820)),
            ("setup_end", origin + Duration::from_millis(1_040)),
        ];
        let page = [("fetchStart".to_string(), 6_079.0), ("vault_checked".to_string(), 6_779.4)];
        assert_eq!(
            format_line(&desktop, &page, "parent=explorer.exe flags=").unwrap(),
            "origin_epoch_ms=5000 parent=explorer.exe flags= run=+0 setup_start=+820 setup_end=+1040 page.fetchStart=+1079 page.vault_checked=+1779"
        );
    }

    #[test]
    fn the_report_waits_for_the_broker_start_and_carries_its_marks_once() {
        static RECORDED: Mutex<Launch> = Mutex::new(Launch { marks: Vec::new(), reported: false });
        let origin = UNIX_EPOCH + Duration::from_millis(1_000);
        RECORDED.lock().unwrap().marks.push(("run", origin));
        // The broker starts behind the window and marks itself after the page has reported.
        let marks = marks_once_started(&RECORDED, || {
            RECORDED.lock().unwrap().marks.push(("broker_ready", origin + Duration::from_millis(900)));
        })
        .unwrap();
        assert_eq!(marks.iter().map(|(stage, _)| *stage).collect::<Vec<_>>(), ["run", "broker_ready"]);
        // A reload of the page in the same process is not a new launch.
        assert!(marks_once_started(&RECORDED, || {}).is_none());
    }

    #[test]
    fn the_launcher_is_named_by_file_name_and_switch_names_only() {
        let args = [
            r"C:\Program Files\Key-Vault\key-vault-desktop.exe".to_string(),
            "--autostart".to_string(),
            "--token=secret-value".to_string(),
            "chrome-extension://abc/".to_string(),
            "--bad switch".to_string(),
        ];
        assert_eq!(
            launch_origin(Some(r"C:\Program Files\Mail-Thunder\mail-thunder.exe"), &args),
            "parent=mail-thunder.exe flags=--autostart,--token"
        );
        assert_eq!(launch_origin(None, &args[..1]), "parent=unknown flags=");
        // A name with characters outside the short ASCII set is not written.
        assert_eq!(launch_origin(Some("bad name.exe"), &[]), "parent=unknown flags=");
    }

    #[cfg(windows)]
    #[test]
    fn the_parent_of_this_test_process_is_read_from_the_real_process_snapshot() {
        // The test binary is started by cargo (or another runner); whichever it is, it has a name.
        let name = parent_exe_name().expect("the parent of the test process is in the snapshot");
        assert!(plain_name(&name), "{name}");
        assert!(name.to_ascii_lowercase().ends_with(".exe"), "{name}");
        assert!(launch_origin(Some(&name), &[]).starts_with(&format!("parent={name} ")));
    }

    #[test]
    fn page_marks_that_are_not_short_names_or_finite_times_are_dropped() {
        let origin = UNIX_EPOCH + Duration::from_millis(1_000);
        let page = [
            ("has space".to_string(), 1_500.0),
            ("x".repeat(MAX_MARK_NAME + 1), 1_500.0),
            ("".to_string(), 1_500.0),
            ("nan".to_string(), f64::NAN),
            ("ok".to_string(), 1_500.0),
        ];
        assert_eq!(format_line(&[("run", origin)], &page, "").unwrap(), "origin_epoch_ms=1000 run=+0 page.ok=+500");
    }

    #[test]
    fn the_log_keeps_only_the_newest_launches() {
        let directory = std::env::temp_dir().join(format!(
            "key-vault-startup-timing-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
        ));
        let path = directory.join(LOG_FILE);
        for index in 0..5 {
            append_kept(&path, &format!("launch {index}"), 3).unwrap();
        }
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_dir_all(&directory).unwrap();
        assert_eq!(text, "launch 2\nlaunch 3\nlaunch 4\n");
    }
}

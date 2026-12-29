use super::{probe_arguments, SshProbeProfile};
use crate::passkey_pipe_peer::known_folder;
use crate::ssh_askpass::{AskpassServer, NONCE_ENV};
use std::{
    ffi::OsString,
    io,
    os::windows::{ffi::OsStringExt, io::AsRawHandle, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::WAIT_TIMEOUT,
    System::{
        SystemInformation::GetSystemDirectoryW,
        Threading::{WaitForSingleObject, CREATE_NO_WINDOW},
    },
    UI::Shell::FOLDERID_ProgramData,
};
use zeroize::Zeroizing;

#[derive(Debug, Eq, PartialEq)]
pub enum ProbeOutcome {
    Connected,
    Cancelled,
    Expired,
    Failed,
}

struct RunningSsh(Child);

impl Drop for RunningSsh {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(crate) fn windows_system_directory() -> io::Result<PathBuf> {
    let mut path = [0; 260];
    let size = unsafe { GetSystemDirectoryW(path.as_mut_ptr(), path.len() as u32) } as usize;
    if size == 0 || size >= path.len() {
        return Err(io::Error::other("Windows system directory unavailable"));
    }
    Ok(PathBuf::from(OsString::from_wide(&path[..size])))
}

/// None while ssh still runs with its passphrase. A key without a passphrase connects and ends
/// without ever asking, so the exit code counts before a missed hand-over does.
fn outcome_after_handoff(delivered: bool, ended: &io::Result<Option<ExitStatus>>) -> Option<ProbeOutcome> {
    match ended {
        Ok(Some(status)) if status.success() => Some(ProbeOutcome::Connected),
        Ok(None) if delivered => None,
        _ => Some(ProbeOutcome::Failed),
    }
}

fn command_for_probe(
    system: &Path,
    helper: &Path,
    arguments: &[String],
    nonce: &str,
) -> io::Result<Command> {
    let root = system
        .parent()
        .ok_or_else(|| io::Error::other("Windows directory unavailable"))?;
    let mut command = Command::new(system.join("OpenSSH").join("ssh.exe"));
    command
        .args(arguments)
        .current_dir(system)
        .env_clear()
        .env("SystemRoot", root)
        .env("ProgramData", known_folder(&FOLDERID_ProgramData)?)
        .env("SSH_ASKPASS", helper)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env(NONCE_ENV, nonce)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    Ok(command)
}

fn interrupted(deadline: Instant, cancelled: &dyn Fn() -> bool) -> Option<ProbeOutcome> {
    if cancelled() {
        Some(ProbeOutcome::Cancelled)
    } else if Instant::now() >= deadline {
        Some(ProbeOutcome::Expired)
    } else {
        None
    }
}

// The desktop consumes the approval before calling this function. Its cancel predicate must
// stay active until SSH exits so a vault lock also ends an already-started probe.
pub fn run_approved_probe(
    profile: &SshProbeProfile<'_>,
    secret: Zeroizing<Vec<u8>>,
    deadline: Instant,
    cancelled: &dyn Fn() -> bool,
) -> ProbeOutcome {
    if let Some(outcome) = interrupted(deadline, cancelled) {
        return outcome;
    }
    let Ok(arguments) = probe_arguments(profile) else {
        return ProbeOutcome::Failed;
    };
    let result = (|| {
        let system = windows_system_directory()?;
        let helper = std::env::current_exe()?;
        let pipe = AskpassServer::listen()?;
        let command = command_for_probe(&system, &helper, &arguments, pipe.nonce())?;
        Ok::<_, io::Error>((pipe, command))
    })();
    let Ok((pipe, mut command)) = result else {
        return ProbeOutcome::Failed;
    };
    if let Some(outcome) = interrupted(deadline, cancelled) {
        return outcome;
    }
    let Ok(child) = command.spawn() else {
        return ProbeOutcome::Failed;
    };
    let mut child = RunningSsh(child);
    let handoff = pipe.deliver(
        child.0.id(),
        profile.identity,
        deadline,
        &|| {
            cancelled()
                || unsafe { WaitForSingleObject(child.0.as_raw_handle(), 0) } != WAIT_TIMEOUT
        },
        &secret,
    );
    drop(secret);
    loop {
        if let Some(outcome) = interrupted(deadline, cancelled) {
            return outcome;
        }
        let ended = child.0.try_wait();
        if let Some(outcome) = outcome_after_handoff(handoff.is_ok(), &ended) {
            return outcome;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_uses_system_binary_and_explicit_environment() {
        let system = windows_system_directory().unwrap();
        let helper = system.join("fixture only.exe");
        let arguments = ["-V".to_owned()];
        let mut command = command_for_probe(&system, &helper, &arguments, "test nonce").unwrap();
        assert_eq!(
            command.get_program(),
            system.join("OpenSSH").join("ssh.exe")
        );
        assert_eq!(
            command.get_envs().count(),
            5,
            "only the fixed Windows and askpass variables are passed"
        );
        let output = command.stderr(Stdio::piped()).output().unwrap();
        assert!(
            output.status.success(),
            "{}: {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn ssh_that_ends_well_without_asking_for_a_passphrase_is_connected() {
        let system = windows_system_directory().unwrap();
        let ended = |code: &str| {
            Command::new(system.join("cmd.exe")).args(["/d", "/c", "exit", code]).status().map(Some)
        };
        assert_eq!(outcome_after_handoff(false, &ended("0")), Some(ProbeOutcome::Connected));
        assert_eq!(outcome_after_handoff(false, &ended("255")), Some(ProbeOutcome::Failed));
        assert_eq!(outcome_after_handoff(true, &ended("255")), Some(ProbeOutcome::Failed));
        assert_eq!(outcome_after_handoff(false, &Ok(None)), Some(ProbeOutcome::Failed));
        assert_eq!(outcome_after_handoff(true, &Ok(None)), None);
    }

    #[test]
    fn ssh_refuses_cancelled_or_expired_approval_before_launch() {
        let profile = SshProbeProfile {
            host: "unused.invalid",
            user: "fixture",
            port: 22,
            identity: Path::new("unused"),
            known_hosts: Path::new("unused"),
        };
        let secret = || Zeroizing::new(b"fixture only".to_vec());
        let now = Instant::now();
        assert_eq!(
            run_approved_probe(&profile, secret(), now + Duration::from_secs(1), &|| true),
            ProbeOutcome::Cancelled
        );
        assert_eq!(
            run_approved_probe(&profile, secret(), now, &|| false),
            ProbeOutcome::Expired
        );
    }
}

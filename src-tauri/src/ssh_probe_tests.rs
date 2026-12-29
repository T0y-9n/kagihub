use super::{matches_key_passphrase_prompt, probe_arguments, SshProbeProfile};
use std::path::Path;

fn profile() -> SshProbeProfile<'static> {
    SshProbeProfile {
        host: "vault.example.test",
        user: "deploy",
        port: 10022,
        identity: Path::new("C:/Test Vault/ssh/probe_key"),
        known_hosts: Path::new("C:/Test Vault/ssh/known_hosts"),
    }
}

#[test]
fn probe_ignores_ssh_config_and_has_one_fixed_remote_operation() {
    let args = probe_arguments(&profile()).expect("valid local profile");
    assert_eq!(&args[..2], ["-F", "none"]);
    assert_eq!(
        &args[args.len() - 3..],
        ["--", "deploy@vault.example.test", "true"]
    );
    for option in [
        "IdentitiesOnly=yes",
        "IdentityAgent=none",
        "StrictHostKeyChecking=yes",
        "GlobalKnownHostsFile=none",
        "UserKnownHostsFile=\"C:/Test Vault/ssh/known_hosts\"",
        "PreferredAuthentications=publickey",
        "PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no",
        "NumberOfPasswordPrompts=1",
        "ClearAllForwardings=yes",
        "ForwardAgent=no",
        "RequestTTY=no",
    ] {
        assert!(args.iter().any(|arg| arg == option), "missing {option}");
    }
}

#[test]
fn rejects_untrusted_profile_syntax_before_launch() {
    for invalid in [
        SshProbeProfile {
            host: "--help",
            ..profile()
        },
        SshProbeProfile {
            host: "test..example",
            ..profile()
        },
        SshProbeProfile {
            user: "user@other",
            ..profile()
        },
        SshProbeProfile {
            port: 0,
            ..profile()
        },
        SshProbeProfile {
            identity: Path::new("relative/key"),
            ..profile()
        },
        SshProbeProfile {
            known_hosts: Path::new("C:/unsafe%h/known_hosts"),
            ..profile()
        },
        SshProbeProfile {
            known_hosts: Path::new("C:/unsafe\"/known_hosts"),
            ..profile()
        },
        SshProbeProfile {
            identity: Path::new(r"\\server\share\ssh_key"),
            ..profile()
        },
        SshProbeProfile {
            known_hosts: Path::new("C:/unsafe/../known_hosts"),
            ..profile()
        },
    ] {
        assert!(probe_arguments(&invalid).is_err());
    }
}

#[test]
fn asks_only_for_the_selected_private_key_without_a_confirmation_hint() {
    let identity = profile().identity;
    let expected = "Enter passphrase for key 'C:/Test Vault/ssh/probe_key': ";
    assert!(matches_key_passphrase_prompt(identity, expected, None));
    assert!(!matches_key_passphrase_prompt(
        identity,
        expected,
        Some("confirm")
    ));
    assert!(!matches_key_passphrase_prompt(
        identity,
        "deploy@vault.example.test's password: ",
        None
    ));
    assert!(!matches_key_passphrase_prompt(
        identity,
        "Enter passphrase for key 'C:/Test Vault/ssh/other_key': ",
        None
    ));
    assert!(!matches_key_passphrase_prompt(
        identity,
        "sudo password: ",
        None
    ));
}

#[cfg(windows)]
#[test]
fn windows_openssh_reads_options_without_a_connection() {
    use std::process::Command;
    let ssh = Path::new(r"C:\Windows\System32\OpenSSH\ssh.exe");
    let output = Command::new(ssh)
        .arg("-G")
        .args(probe_arguments(&profile()).expect("valid local profile"))
        .output()
        .expect("Windows OpenSSH should be installed");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let config = String::from_utf8(output.stdout).expect("valid options");
    for option in [
        "hostname vault.example.test",
        "port 10022",
        "userknownhostsfile C:/Test Vault/ssh/known_hosts",
        "passwordauthentication no",
        "stricthostkeychecking true",
    ] {
        assert!(
            config.lines().any(|line| line == option),
            "missing {option}"
        );
    }
}

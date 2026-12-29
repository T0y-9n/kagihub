use std::path::{Component, Path};

pub struct SshProbeProfile<'a> {
    pub host: &'a str,
    pub user: &'a str,
    pub port: u16,
    pub identity: &'a Path,
    pub known_hosts: &'a Path,
}

fn safe_local_path(path: &Path) -> Result<String, &'static str> {
    let value = path.to_str().ok_or("SSH_PROFILE_PATH_INVALID")?;
    let normalized = value.replace('\\', "/");
    if !path.is_absolute()
        || normalized.starts_with("//")
        || path.components().any(|part| part == Component::ParentDir)
        || value
            .chars()
            .any(|c| c.is_control() || matches!(c, '"' | '%' | '$'))
    {
        return Err("SSH_PROFILE_PATH_INVALID");
    }
    Ok(normalized)
}

pub fn probe_arguments(profile: &SshProbeProfile<'_>) -> Result<Vec<String>, &'static str> {
    let dns_label = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label.as_bytes()[0].is_ascii_alphanumeric()
            && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
            && label
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    };
    let user_start = profile.user.as_bytes().first().copied();
    if profile.port == 0
        || profile.host.len() > 253
        || !profile.host.split('.').all(dns_label)
        || profile.user.len() > 32
        || !user_start.is_some_and(|c| c.is_ascii_lowercase() || c == b'_')
        || !profile
            .user
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'_' | b'-'))
    {
        return Err("SSH_PROFILE_INVALID");
    }
    let identity = safe_local_path(profile.identity)?;
    let known_hosts = safe_local_path(profile.known_hosts)?;
    let mut args = vec![
        "-F".into(),
        "none".into(),
        "-p".into(),
        profile.port.to_string(),
        "-i".into(),
        identity,
    ];
    let known_hosts_option = format!("UserKnownHostsFile=\"{known_hosts}\"");
    for option in [
        "IdentitiesOnly=yes",
        "IdentityAgent=none",
        "CertificateFile=none",
        "PreferredAuthentications=publickey",
        "PubkeyAuthentication=yes",
        "PasswordAuthentication=no",
        "KbdInteractiveAuthentication=no",
        "BatchMode=no",
        "NumberOfPasswordPrompts=1",
        "ConnectTimeout=8",
        "StrictHostKeyChecking=yes",
        "GlobalKnownHostsFile=none",
        &known_hosts_option,
        "UpdateHostKeys=no",
        "VerifyHostKeyDNS=no",
        "ClearAllForwardings=yes",
        "ForwardAgent=no",
        "ForwardX11=no",
        "RequestTTY=no",
        "ProxyCommand=none",
        "ProxyJump=none",
        "PermitLocalCommand=no",
        "StdinNull=yes",
    ] {
        args.push("-o".into());
        args.push(option.into());
    }
    args.extend([
        "--".into(),
        format!("{}@{}", profile.user, profile.host),
        "true".into(),
    ]);
    Ok(args)
}

pub fn matches_key_passphrase_prompt(identity: &Path, prompt: &str, hint: Option<&str>) -> bool {
    if hint.is_some() {
        return false;
    }
    let Ok(path) = safe_local_path(identity) else {
        return false;
    };
    // OpenSSH formats the configured identity with a 100-byte precision.
    let truncated = &path.as_bytes()[..path.len().min(100)];
    let Ok(name) = std::str::from_utf8(truncated) else {
        return false;
    };
    prompt == format!("Enter passphrase for key '{name}': ")
}

pub(crate) mod windows_run;

#[cfg(test)]
#[path = "ssh_probe_tests.rs"]
mod tests;

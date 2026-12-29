use crate::{
    passkey_pipe::{connect_verified_at, write_message, PipeReader, PipeServer},
    passkey_pipe_frame::read_frame,
    passkey_pipe_peer::verify_installed_peer,
    ssh_probe::matches_key_passphrase_prompt,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::{
    env,
    io::{self, Read, Write},
    os::windows::io::AsRawHandle,
    path::Path,
    time::{Duration, Instant},
};
use windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId;
use zeroize::Zeroizing;

pub const NONCE_ENV: &str = "KV_SSH_ASKPASS_NONCE";
const MAX_SECRET_BYTES: usize = 1022;
const DESKTOP_EXE: &str = "key-vault-desktop.exe";
const ACK: u8 = 1;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PromptRequest {
    ssh_pid: u32,
    prompt: String,
    hint: Option<String>,
}

fn invalid_input() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "SSH askpass request is invalid")
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "SSH askpass expired")
}

fn pipe_name(nonce: &str) -> io::Result<Vec<u16>> {
    if nonce.len() != 32
        || !nonce
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid_input());
    }
    Ok(format!(r"\\.\pipe\Ryuko.KeyVault.SshAskpass.v1.{nonce}")
        .encode_utf16()
        .chain(Some(0))
        .collect())
}

fn validate_secret(secret: &[u8]) -> io::Result<()> {
    if secret.is_empty()
        || secret.len() > MAX_SECRET_BYTES
        || secret.iter().any(|byte| matches!(byte, 0 | b'\r' | b'\n'))
    {
        return Err(invalid_input());
    }
    Ok(())
}

fn write_secret(writer: &mut impl Write, secret: &[u8]) -> io::Result<()> {
    validate_secret(secret)?;
    writer.write_all(&(secret.len() as u16).to_be_bytes())?;
    writer.write_all(secret)
}

fn read_secret(reader: &mut impl Read) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut length = [0; 2];
    reader.read_exact(&mut length)?;
    let length = u16::from_be_bytes(length) as usize;
    if !(1..=MAX_SECRET_BYTES).contains(&length) {
        return Err(invalid_input());
    }
    let mut secret = Zeroizing::new(vec![0; length]);
    reader.read_exact(&mut secret)?;
    validate_secret(&secret)?;
    Ok(secret)
}

pub struct AskpassServer {
    pipe: PipeServer,
    nonce: String,
}

impl AskpassServer {
    pub fn listen() -> io::Result<Self> {
        let mut random = [0u8; 16];
        rand::rngs::OsRng.fill_bytes(&mut random);
        let nonce = data_encoding::HEXLOWER.encode(&random);
        let pipe = PipeServer::listen_one_shot(&pipe_name(&nonce)?)?;
        Ok(Self { pipe, nonce })
    }

    pub fn nonce(&self) -> &str {
        &self.nonce
    }

    pub fn deliver(
        self,
        ssh_pid: u32,
        identity: &Path,
        deadline: Instant,
        cancelled: &dyn Fn() -> bool,
        secret: &[u8],
    ) -> io::Result<()> {
        let (client, pid) = loop {
            if cancelled() || Instant::now() >= deadline {
                return Err(timed_out());
            }
            if let Some(peer) = self.pipe.try_accept_connection()? {
                break peer;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let _peer = verify_installed_peer(pid, DESKTOP_EXE)?;
        let mut reader = PipeReader { file: client.file(), deadline, cancelled };
        let request: PromptRequest = serde_json::from_value(read_frame(&mut reader)?)?;
        if request.ssh_pid != ssh_pid
            || !matches_key_passphrase_prompt(identity, &request.prompt, request.hint.as_deref())
            || cancelled()
            || Instant::now() >= deadline
        {
            return Err(invalid_input());
        }
        write_secret(&mut client.file(), secret)?;
        let mut ack = [0];
        reader.read_exact(&mut ack)?;
        if ack != [ACK] {
            return Err(invalid_input());
        }
        Ok(())
    }
}

fn run_helper(nonce: &str) -> io::Result<()> {
    let mut args = env::args_os().skip(1);
    let prompt = args.next().and_then(|value| value.into_string().ok()).ok_or_else(invalid_input)?;
    let hint = env::var_os("SSH_ASKPASS_PROMPT");
    if prompt.len() > 200 || args.next().is_some() || hint.is_some() {
        return Err(invalid_input());
    }

    // This is the separate stdout pipe created by OpenSSH to collect askpass output.
    // A regular console or a substituted reader does not match the PID held by the desktop.
    let stdout = io::stdout().lock();
    let mut ssh_pid = 0;
    if unsafe { GetNamedPipeServerProcessId(stdout.as_raw_handle(), &mut ssh_pid) } == 0 || ssh_pid == 0 {
        return Err(invalid_input());
    }
    let (mut file, _desktop) = connect_verified_at(&pipe_name(nonce)?)?;
    let request = PromptRequest { ssh_pid, prompt, hint: None };
    write_message(&file, &serde_json::to_value(request)?)?;
    let mut reader = PipeReader {
        file: &file,
        deadline: Instant::now() + Duration::from_secs(10),
        cancelled: &|| false,
    };
    let secret = read_secret(&mut reader)?;
    file.write_all(&[ACK])?;
    let mut stdout = stdout;
    stdout.write_all(&secret)?;
    stdout.write_all(b"\n")?;
    stdout.flush()
}

pub fn run_if_requested() -> Option<i32> {
    let nonce = env::var_os(NONCE_ENV)?;
    Some(match nonce.to_str().map(run_helper) {
        Some(Ok(())) => 0,
        _ => 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_frame_matches_openssh_line_limits() {
        let mut frame = Vec::new();
        write_secret(&mut frame, b"fixture only").unwrap();
        assert_eq!(&*read_secret(&mut frame.as_slice()).unwrap(), b"fixture only");
        for invalid in [b"".as_slice(), b"one\ntwo", b"one\0two", b"one\rtwo"] {
            assert!(write_secret(&mut Vec::new(), invalid).is_err());
        }
        assert!(read_secret(&mut [255, 255].as_slice()).is_err());
    }

    #[test]
    fn pipe_name_is_scoped_to_a_generated_nonce() {
        let value = AskpassServer::listen().unwrap();
        assert_eq!(value.nonce().len(), 32);
        assert!(pipe_name(value.nonce()).is_ok());
        assert!(pipe_name(r"\\.\pipe\untrusted").is_err());
    }
}

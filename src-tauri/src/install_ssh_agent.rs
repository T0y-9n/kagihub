use crate::{
    install_ssh_binding::InstallSshBinding,
    passkey_pipe::{available_bytes, PipeClient, PipeReader, PipeServer},
    ssh_agent::{
        frame, push_string, MAX_AGENT_MESSAGE, SSH2_AGENTC_REQUEST_IDENTITIES,
        SSH2_AGENTC_SIGN_REQUEST, SSH2_AGENT_FAILURE, SSH2_AGENT_IDENTITIES_ANSWER,
        SSH2_AGENT_SIGN_RESPONSE,
    },
};
use ring::signature;
use std::{
    collections::HashMap,
    io::{self, Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, RecvTimeoutError, SyncSender},
        Arc, LazyLock, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use tauri::ipc::Channel;
use windows_sys::Win32::System::Threading::{
    OpenProcess, TerminateProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
};

const ED25519: &[u8] = b"ssh-ed25519";
const SESSION_BIND_REQUEST: u8 = 27;
const AGENT_SUCCESS: u8 = 6;
const POLL_INTERVAL: Duration = Duration::from_millis(10);
type Signer = Box<dyn FnOnce(Vec<u8>, &dyn Fn() -> bool) -> Option<Vec<u8>> + Send>;

pub(crate) struct InstallSigning {
    pub(crate) public_key: String,
    pub(crate) sign: Signer,
}

#[derive(Clone, serde::Serialize)]
#[cfg_attr(test, derive(serde::Deserialize))]
#[serde(rename_all = "camelCase")]
pub(crate) struct InstallSignRequest {
    request_id: String,
    data: Vec<u8>,
}

static SIGN_REPLIES: LazyLock<Mutex<HashMap<String, SyncSender<Vec<u8>>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

pub(crate) fn renderer_signer(
    public_key: String,
    channel: Channel<InstallSignRequest>,
) -> InstallSigning {
    InstallSigning {
        public_key,
        sign: Box::new(move |data, active| {
            let request_id = data_encoding::HEXLOWER.encode(&rand::random::<[u8; 16]>());
            let (sender, receiver) = mpsc::sync_channel(1);
            SIGN_REPLIES.lock().ok()?.insert(request_id.clone(), sender);
            let result = if channel
                .send(InstallSignRequest {
                    request_id: request_id.clone(),
                    data,
                })
                .is_ok()
            {
                loop {
                    if !active() {
                        break None;
                    }
                    match receiver.recv_timeout(POLL_INTERVAL) {
                        Ok(signature) => break Some(signature),
                        Err(RecvTimeoutError::Timeout) => {}
                        Err(RecvTimeoutError::Disconnected) => break None,
                    }
                }
            } else {
                None
            };
            SIGN_REPLIES.lock().ok()?.remove(&request_id);
            result
        }),
    }
}

#[tauri::command]
pub(crate) fn app_handoff_install_signature(
    request_id: String,
    signature: Vec<u8>,
) -> Result<(), String> {
    if signature.len() > 128 {
        return Err("APP_HANDOFF_INSTALL_SIGNATURE_INVALID".into());
    }
    let sender = SIGN_REPLIES
        .lock()
        .map_err(|_| "APP_HANDOFF_INSTALL_SIGNATURE_INVALID")?
        .remove(&request_id)
        .ok_or("APP_HANDOFF_INSTALL_SIGNATURE_EXPIRED")?;
    sender
        .try_send(signature)
        .map_err(|_| "APP_HANDOFF_INSTALL_SIGNATURE_EXPIRED".into())
}

pub(crate) struct InstallSshAgent {
    nonce: String,
    public_key: String,
    stopped: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl InstallSshAgent {
    pub(crate) fn start(
        signing: InstallSigning,
        host_key: Vec<u8>,
        user: String,
        generation: u64,
        deadline: Instant,
    ) -> io::Result<Self> {
        let public_key = signing.public_key;
        let (identity, public_bytes) = parse_ed25519_identity(&public_key).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "Invalid Ed25519 public key")
        })?;
        let binding = InstallSshBinding::new(generation, deadline, host_key, identity, user);
        let nonce = data_encoding::HEXLOWER.encode(&rand::random::<[u8; 16]>());
        let agent = PipeServer::listen_openssh(&pipe_name(&nonce, "agent"))?;
        let lease = PipeServer::listen_openssh(&pipe_name(&nonce, "lease"))?;
        let stopped = Arc::new(AtomicBool::new(false));
        let worker_stopped = stopped.clone();
        let worker = thread::Builder::new().spawn(move || {
            let _ = serve(
                agent,
                lease,
                binding,
                deadline,
                public_bytes,
                signing.sign,
                &worker_stopped,
            );
        })?;
        Ok(Self {
            nonce,
            public_key,
            stopped,
            worker: Some(worker),
        })
    }

    pub(crate) fn nonce(&self) -> &str {
        &self.nonce
    }

    pub(crate) fn public_key(&self) -> &str {
        &self.public_key
    }
}

impl Drop for InstallSshAgent {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn pipe_name(nonce: &str, role: &str) -> Vec<u16> {
    format!(r"\\.\pipe\Ryuko.KeyVault.ServerInstall.v1.{nonce}.{role}")
        .encode_utf16()
        .chain(Some(0))
        .collect()
}

fn parse_ed25519_identity(public_key: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let encoded = public_key.strip_prefix("ssh-ed25519 ")?;
    if encoded.len() != 68 {
        return None;
    }
    let identity = data_encoding::BASE64.decode(encoded.as_bytes()).ok()?;
    let mut offset = 0;
    let algorithm = crate::ssh_agent::read_string(&identity, &mut offset).ok()?;
    let public = crate::ssh_agent::read_string(&identity, &mut offset).ok()?;
    (algorithm == ED25519 && public.len() == 32 && offset == identity.len())
        .then_some((identity, public))
}

fn verify_signature(public_key: &[u8], data: &[u8], ssh_signature: &[u8]) -> bool {
    let mut offset = 0;
    let Ok(algorithm) = crate::ssh_agent::read_string(ssh_signature, &mut offset) else {
        return false;
    };
    let Ok(bytes) = crate::ssh_agent::read_string(ssh_signature, &mut offset) else {
        return false;
    };
    algorithm == ED25519
        && offset == ssh_signature.len()
        && signature::UnparsedPublicKey::new(&signature::ED25519, public_key)
            .verify(data, &bytes)
            .is_ok()
}

struct ScopedSsh(OwnedHandle);

impl ScopedSsh {
    fn open(pid: u32) -> io::Result<Self> {
        let expected = crate::ssh_probe::windows_run::windows_system_directory()?
            .join("OpenSSH")
            .join("ssh.exe");
        let handle = unsafe {
            OpenProcess(
                PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE,
                0,
                pid,
            )
        };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let process = unsafe { OwnedHandle::from_raw_handle(handle) };
        let observed = crate::passkey_pipe_peer::process_path(process.as_raw_handle())?;
        if !observed
            .to_string_lossy()
            .eq_ignore_ascii_case(&expected.to_string_lossy())
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "Unexpected SSH client image",
            ));
        }
        Ok(Self(process))
    }
}

impl Drop for ScopedSsh {
    fn drop(&mut self) {
        // The retained handle refers to the same process even after its PID is reused.
        unsafe { TerminateProcess(self.0.as_raw_handle(), 1) };
    }
}

fn serve(
    agent: PipeServer,
    lease: PipeServer,
    mut binding: InstallSshBinding,
    deadline: Instant,
    public_bytes: Vec<u8>,
    signer: Signer,
    stopped: &AtomicBool,
) -> io::Result<()> {
    let stopped = || stopped.load(Ordering::Acquire);
    let Some((lease, _)) = accept_while(&lease, || !stopped() && binding.active())? else {
        return Ok(());
    };
    // SSH can open its agent before Node sends the child PID. The listener is
    // already reserved, but no agent request is read until that PID arrives.
    let mut pid = [0; 4];
    PipeReader {
        file: lease.file(),
        deadline,
        cancelled: &|| stopped() || !binding.active(),
    }
    .read_exact(&mut pid)?;
    let Some(ssh_pid) = std::num::NonZeroU32::new(u32::from_be_bytes(pid)) else {
        return Ok(());
    };
    let lease_ended = || stopped() || available_bytes(lease.file()).is_err();
    let Some((client, pid)) = accept_while(&agent, || !lease_ended() && binding.active())? else {
        return Ok(());
    };
    if pid != ssh_pid.get() {
        return Ok(());
    }
    let _ssh = ScopedSsh::open(pid)?;
    let _ = handle_client(
        client,
        &mut binding,
        deadline,
        &public_bytes,
        signer,
        &lease_ended,
    );
    // Some OpenSSH builds close the agent once authentication finishes. Keep
    // the lease alive so locking also stops the authenticated SSH connection.
    drop(agent);
    while !lease_ended() && binding.active() {
        thread::sleep(POLL_INTERVAL);
    }
    Ok(())
}

fn accept_while(
    pipe: &PipeServer,
    active: impl Fn() -> bool,
) -> io::Result<Option<(PipeClient<'_>, u32)>> {
    while active() {
        if let Some(connection) = pipe.try_accept_connection()? {
            return Ok(Some(connection));
        }
        thread::sleep(POLL_INTERVAL);
    }
    Ok(None)
}

fn handle_client(
    client: PipeClient<'_>,
    binding: &mut InstallSshBinding,
    deadline: Instant,
    public_key: &[u8],
    signer: Signer,
    cancelled: &dyn Fn() -> bool,
) -> io::Result<()> {
    let mut file = client.file();
    let mut signer = Some(signer);
    loop {
        let mut reader = PipeReader {
            file,
            deadline,
            cancelled: &|| cancelled() || !binding.active(),
        };
        let mut size = [0; 4];
        reader.read_exact(&mut size)?;
        let size = u32::from_be_bytes(size) as usize;
        if !(1..=MAX_AGENT_MESSAGE).contains(&size) {
            break;
        }
        let mut request = vec![0; size];
        reader.read_exact(&mut request)?;
        let response = match request[0] {
            SESSION_BIND_REQUEST if binding.bind(&request) => vec![AGENT_SUCCESS],
            SSH2_AGENTC_REQUEST_IDENTITIES if request.len() == 1 => {
                let mut response = vec![SSH2_AGENT_IDENTITIES_ANSWER];
                response.extend_from_slice(&1_u32.to_be_bytes());
                push_string(&mut response, binding.identity());
                push_string(&mut response, b"");
                response
            }
            SSH2_AGENTC_SIGN_REQUEST => match binding.authorize_sign(&request) {
                Some(data) => {
                    let signature = signer.take().and_then(|sign| {
                        sign(data.clone(), &|| {
                            !cancelled() && binding.may_release_signature()
                        })
                    });
                    if let Some(blob) =
                        signature.filter(|blob| verify_signature(public_key, &data, blob))
                    {
                        let mut response = vec![SSH2_AGENT_SIGN_RESPONSE];
                        push_string(&mut response, &blob);
                        response
                    } else {
                        vec![SSH2_AGENT_FAILURE]
                    }
                }
                None => vec![SSH2_AGENT_FAILURE],
            },
            _ => vec![SSH2_AGENT_FAILURE],
        };
        if cancelled()
            || !binding.active()
            || (response[0] == SSH2_AGENT_SIGN_RESPONSE && !binding.may_release_signature())
        {
            break;
        }
        file.write_all(&frame(&response))?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn test_signing() -> InstallSigning {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    let key = Ed25519KeyPair::from_seed_unchecked(&rand::random::<[u8; 32]>()).unwrap();
    let mut identity = Vec::new();
    push_string(&mut identity, ED25519);
    push_string(&mut identity, key.public_key().as_ref());
    renderer_signer(
        format!("ssh-ed25519 {}", data_encoding::BASE64.encode(&identity)),
        Channel::new(move |body| {
            let tauri::ipc::InvokeResponseBody::Json(body) = body else {
                return Err(tauri::Error::Io(io::Error::other(
                    "Unexpected channel message",
                )));
            };
            let request: InstallSignRequest = serde_json::from_str(&body)?;
            let mut blob = Vec::new();
            push_string(&mut blob, ED25519);
            push_string(&mut blob, key.sign(&request.data).as_ref());
            app_handoff_install_signature(request.request_id, blob)
                .map_err(|error| tauri::Error::Io(io::Error::other(error)))
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app_handoff::{app_handoff_set_vault_unlocked, unlock_test_session};
    use std::{
        fs,
        path::Path,
        process::{Command, Stdio},
    };

    #[test]
    #[ignore = "requires the isolated WSL sshd on the local test port"]
    fn windows_openssh_authenticates_and_stops_when_the_vault_locks() {
        let test_root = std::env::var("KV_G07_TEST_ROOT").expect("isolated sshd directory");
        assert!(
            test_root.starts_with("/tmp/kv-g07-")
                && test_root[12..]
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        );
        let port: u16 = std::env::var("KV_G07_TEST_PORT").unwrap().parse().unwrap();
        assert!(port >= 24000);
        let wsl = |args: &[&str]| {
            Command::new("wsl.exe")
                .args(["-d", "Ubuntu-24.04", "--"])
                .args(args)
                .output()
                .unwrap()
        };
        let host = wsl(&["cat", &format!("{test_root}/host.pub")]);
        assert!(host.status.success());
        let host = String::from_utf8(host.stdout).unwrap();
        let host_line = host
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
        let host_blob = data_encoding::BASE64
            .decode(host_line.split_once(' ').unwrap().1.as_bytes())
            .unwrap();
        let known_hosts = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("kv-g07-{:016x}.known_hosts", rand::random::<u64>()));
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&known_hosts)
            .unwrap()
            .write_all(format!("[127.0.0.1]:{port} {host_line}\n").as_bytes())
            .unwrap();
        let (_session, generation) = unlock_test_session();
        let agent = InstallSshAgent::start(
            test_signing(),
            host_blob,
            "root".into(),
            generation,
            Instant::now() + Duration::from_secs(25),
        )
        .unwrap();
        let mut registration = Command::new("wsl.exe")
            .args([
                "-d",
                "Ubuntu-24.04",
                "--",
                "tee",
                &format!("{test_root}/authorized_keys"),
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        writeln!(registration.stdin.take().unwrap(), "{}", agent.public_key()).unwrap();
        assert!(registration.wait().unwrap().success());
        let lease_path = String::from_utf16_lossy(&pipe_name(agent.nonce(), "lease"));
        let mut lease = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(lease_path.trim_end_matches('\0'))
            .unwrap();
        let agent_path = String::from_utf16_lossy(&pipe_name(agent.nonce(), "agent"));
        let ssh =
            Path::new(&std::env::var_os("SystemRoot").unwrap()).join("System32/OpenSSH/ssh.exe");
        let mut child = Command::new(ssh)
            .args([
                "-vv",
                "-F",
                "none",
                "-T",
                "-p",
                &port.to_string(),
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "GlobalKnownHostsFile=none",
                "-o",
                "IdentityFile=none",
                "-o",
                "ConnectTimeout=5",
            ])
            .args([
                "-o",
                &format!(
                    "UserKnownHostsFile=\"{}\"",
                    known_hosts.to_string_lossy().replace('\\', "/")
                ),
            ])
            .args([
                "-o",
                &format!(
                    "IdentityAgent={}",
                    agent_path.trim_end_matches('\0').replace('\\', "\\\\")
                ),
            ])
            .args([
                "root@127.0.0.1",
                "--",
                "printf dedicated-agent-ok; sleep 10",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        lease.write_all(&child.id().to_be_bytes()).unwrap();
        let mut marker = [0; 18];
        let read = child.stdout.as_mut().unwrap().read_exact(&mut marker);
        let locked_at = Instant::now();
        app_handoff_set_vault_unlocked(false, generation + 1).unwrap();
        let output = child.wait_with_output().unwrap();
        fs::remove_file(known_hosts).unwrap();
        assert!(read.is_ok(), "{}", String::from_utf8_lossy(&output.stderr));
        assert_eq!(&marker, b"dedicated-agent-ok");
        assert!(!output.status.success());
        assert!(locked_at.elapsed() < Duration::from_secs(5));
    }
}

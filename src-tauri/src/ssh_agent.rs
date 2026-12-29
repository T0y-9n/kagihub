#[cfg(test)]
mod tests {
    use super::*;

    fn string(value: &[u8]) -> Vec<u8> {
        let mut output = (value.len() as u32).to_be_bytes().to_vec();
        output.extend_from_slice(value);
        output
    }

    #[test]
    fn locked_agent_returns_no_identities() {
        let identity = AgentIdentity {
            key_id: "key-a".into(),
            title: "作業鍵".into(),
            public_blob: vec![1, 2, 3],
        };
        assert_eq!(
            handle_immediate(&[SSH2_AGENTC_REQUEST_IDENTITIES], false, &[identity]).unwrap(),
            vec![SSH2_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 0]
        );
    }

    #[test]
    fn unlocked_agent_returns_public_blobs_and_titles() {
        let identity = AgentIdentity {
            key_id: "key-a".into(),
            title: "作業鍵".into(),
            public_blob: vec![1, 2, 3],
        };
        let answer =
            handle_immediate(&[SSH2_AGENTC_REQUEST_IDENTITIES], true, &[identity]).unwrap();
        assert_eq!(answer[0], SSH2_AGENT_IDENTITIES_ANSWER);
        assert_eq!(&answer[1..5], &1_u32.to_be_bytes());
        assert!(answer.windows(3).any(|part| part == [1, 2, 3]));
    }

    #[test]
    fn sign_request_reads_the_exact_public_blob_and_data() {
        let mut request = vec![SSH2_AGENTC_SIGN_REQUEST];
        request.extend(string(&[7, 8, 9]));
        request.extend(string(b"bytes to sign"));
        request.extend(0_u32.to_be_bytes());
        let parsed = parse_sign_request(&request).unwrap();
        assert_eq!(parsed.public_blob, vec![7, 8, 9]);
        assert_eq!(parsed.data, b"bytes to sign");
    }

    #[test]
    fn malformed_or_oversized_strings_are_refused() {
        let mut request = vec![SSH2_AGENTC_SIGN_REQUEST];
        request.extend((MAX_AGENT_MESSAGE as u32 + 1).to_be_bytes());
        assert!(parse_sign_request(&request).is_err());
        assert!(parse_sign_request(&[SSH2_AGENTC_SIGN_REQUEST, 0, 0, 0, 4, 1]).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn reads_the_authenticode_status_of_an_unsigned_executable() {
        let executable = std::env::current_exe().expect("current executable");
        assert_eq!(executable_signature(&executable), ProcessSignature::Unsigned);
    }

    #[cfg(windows)]
    #[test]
    fn reads_the_authenticode_status_of_a_signed_windows_executable() {
        let windows = std::path::PathBuf::from(std::env::var_os("SystemRoot").expect("Windows root"));
        let executable = windows.join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        assert_eq!(executable_signature(&executable), ProcessSignature::Valid);
    }

    /// Another process that already holds the agent pipe name (with its own instance limit and
    /// access list) must make Key-Vault refuse to serve, instead of queueing behind it.
    #[cfg(windows)]
    #[test]
    fn refuses_to_serve_when_another_process_already_owns_the_pipe_name() {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
            Storage::FileSystem::PIPE_ACCESS_DUPLEX,
            System::Pipes::{CreateNamedPipeW, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT},
        };
        let unique = format!(
            r"\\.\pipe\key-vault-ssh-agent-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let name: Vec<u16> = unique.encode_utf16().chain(Some(0)).collect();
        let squatter = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX,
                PIPE_TYPE_BYTE | PIPE_WAIT,
                PIPE_UNLIMITED_INSTANCES,
                4096,
                4096,
                0,
                std::ptr::null(),
            )
        };
        assert_ne!(squatter, INVALID_HANDLE_VALUE, "the other process must hold the name first");
        let refused = create_agent_pipe(&name).is_err();
        unsafe { CloseHandle(squatter) };
        assert!(refused, "KagiHub created a second instance behind another owner of the pipe");
    }

    #[cfg(windows)]
    #[test]
    fn pipe_access_is_limited_to_the_current_logon_and_system() {
        use std::{os::windows::io::AsRawHandle, ptr::null_mut};
        use windows_sys::Win32::{
            Foundation::LocalFree,
            Security::{
                Authorization::{
                    ConvertSecurityDescriptorToStringSecurityDescriptorW, SDDL_REVISION_1,
                },
                GetKernelObjectSecurity, DACL_SECURITY_INFORMATION,
            },
        };

        let name: Vec<u16> = format!(r"\\.\pipe\key-vault-ssh-agent-access-{}", std::process::id())
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let pipe = create_agent_pipe(&name).unwrap();
        let handle = pipe.as_raw_handle();
        let mut needed = 0;
        unsafe {
            GetKernelObjectSecurity(handle, DACL_SECURITY_INFORMATION, null_mut(), 0, &mut needed);
        }
        assert_ne!(needed, 0);
        let mut descriptor = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
        let result = unsafe {
            GetKernelObjectSecurity(
                handle, DACL_SECURITY_INFORMATION, descriptor.as_mut_ptr().cast(), needed, &mut needed,
            )
        };
        assert_ne!(result, 0);
        let mut text = null_mut();
        let mut length = 0;
        let converted = unsafe {
            ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor.as_mut_ptr().cast(), SDDL_REVISION_1, DACL_SECURITY_INFORMATION,
                &mut text, &mut length,
            )
        };
        assert_ne!(converted, 0);
        let dacl = unsafe {
            let value = String::from_utf16_lossy(std::slice::from_raw_parts(text, length as usize));
            LocalFree(text.cast());
            value
        };
        let logon_sid = crate::passkey_pipe_peer::current_logon_sid().unwrap();
        assert!(dacl.starts_with("D:P"));
        assert_eq!(dacl.matches("(A;").count(), 2);
        assert_eq!(dacl.matches('(').count(), 2);
        assert!(dacl.contains(";;;SY)"));
        assert!(dacl.contains(&format!(";;;{})", logon_sid.to_string_lossy())));
    }

    #[cfg(windows)]
    #[test]
    fn agent_serves_sequential_clients_and_releases_the_listener_when_disabled() {
        use std::{
            fs::OpenOptions,
            io::{Read, Write},
            thread,
            time::Instant,
        };
        use windows_sys::Win32::Foundation::ERROR_PIPE_NOT_CONNECTED;

        let path = format!(r"\\.\pipe\key-vault-ssh-agent-reconnect-{}", std::process::id());
        let name: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
        let shared = SshAgentState::default().0;
        shared.inner.lock().unwrap().enabled = true;
        shared.running.store(true, Ordering::SeqCst);
        let server_state = shared.clone();
        let server_name = name.clone();
        let (stopped, server_exit) = mpsc::channel();
        thread::spawn(move || {
            run_server_at(server_state, &server_name, Duration::from_secs(1));
            stopped.send(()).unwrap();
        });

        let (completed, client_exit) = mpsc::channel();
        thread::spawn(move || {
            let connect = || {
                let deadline = Instant::now() + Duration::from_secs(2);
                loop {
                    match OpenOptions::new().read(true).write(true).open(&path) {
                        Ok(pipe) => return pipe,
                        Err(error) => {
                            assert!(Instant::now() < deadline, "{error}");
                            thread::sleep(Duration::from_millis(10));
                        }
                    }
                }
            };
            for _ in 0..3 {
                let mut pipe = connect();
                pipe.write_all(&frame(&[SSH2_AGENTC_REQUEST_IDENTITIES])).unwrap();
                let mut response = [0; 9];
                pipe.read_exact(&mut response).unwrap();
                assert_eq!(response.as_slice(), frame(&[SSH2_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 0]));
            }
            // A client can legitimately leave an open connection idle between operations.
            // The server closes it at the read deadline so the next connection can proceed.
            let mut idle = connect();
            match idle.read(&mut [0]) {
                Ok(0) => {}
                Err(error) if error.kind() == std::io::ErrorKind::BrokenPipe => {}
                Err(error) if error.raw_os_error() == Some(ERROR_PIPE_NOT_CONNECTED as i32) => {}
                other => panic!("expected the idle connection to close: {other:?}"),
            }
            drop(idle);
            // Establish a final connection before disabling so the listener wakes on every schedule.
            let pipe = connect();
            shared.inner.lock().unwrap().enabled = false;
            drop(pipe);
            completed.send(shared).unwrap();
        });
        let shared = client_exit.recv_timeout(Duration::from_secs(8)).unwrap();
        server_exit.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(!shared.running.load(Ordering::SeqCst));
        assert!(create_agent_pipe(&name).is_ok());
    }
}
use data_encoding::BASE64;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    time::Duration,
};

pub const SSH2_AGENT_FAILURE: u8 = 5;
pub const SSH2_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub const SSH2_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub const SSH2_AGENTC_SIGN_REQUEST: u8 = 13;
pub const SSH2_AGENT_SIGN_RESPONSE: u8 = 14;
pub const MAX_AGENT_MESSAGE: usize = 256 * 1024;
const SIGN_TIMEOUT: Duration = Duration::from_secs(30);
#[cfg(windows)]
const REQUEST_READ_TIMEOUT: Duration = Duration::from_secs(4);

#[derive(Clone, Debug)]
pub struct AgentIdentity {
    pub key_id: String,
    pub title: String,
    pub public_blob: Vec<u8>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentIdentityInput {
    key_id: String,
    title: String,
    public_blob_base64: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentSignRequest {
    request_id: String,
    key_id: String,
    key_title: String,
    process_name: String,
    process_path: Option<String>,
    process_signature: ProcessSignature,
    data_base64: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
enum ProcessSignature {
    Valid,
    Unsigned,
    Unverified,
    Unavailable,
}

struct ClientProcess {
    name: String,
    path: Option<std::path::PathBuf>,
}

impl ClientProcess {
    fn signature(&self) -> ProcessSignature {
        #[cfg(windows)]
        if let Some(path) = &self.path {
            return executable_signature(path);
        }
        ProcessSignature::Unavailable
    }
}

#[derive(Clone, Debug)]
pub struct ParsedSignRequest {
    pub public_blob: Vec<u8>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AgentStatus {
    enabled: bool,
    running: bool,
    pipe_conflict: bool,
    message: String,
}

struct Inner {
    enabled: bool,
    unlocked: bool,
    pipe_conflict: bool,
    message: String,
    identities: Vec<AgentIdentity>,
    pending: VecDeque<AgentSignRequest>,
    responders: HashMap<String, mpsc::Sender<Option<Vec<u8>>>>,
}

struct Shared {
    inner: Mutex<Inner>,
    running: AtomicBool,
    sequence: Mutex<u64>,
}

pub struct SshAgentState(Arc<Shared>);

impl Default for SshAgentState {
    fn default() -> Self {
        Self(Arc::new(Shared {
            inner: Mutex::new(Inner {
                enabled: false,
                unlocked: false,
                pipe_conflict: false,
                message: "切になっています。".into(),
                identities: Vec::new(),
                pending: VecDeque::new(),
                responders: HashMap::new(),
            }),
            running: AtomicBool::new(false),
            sequence: Mutex::new(0),
        }))
    }
}

pub(crate) fn push_string(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u32).to_be_bytes());
    output.extend_from_slice(value);
}

pub(crate) fn read_string(input: &[u8], offset: &mut usize) -> Result<Vec<u8>, String> {
    let length_bytes: [u8; 4] = input
        .get(*offset..*offset + 4)
        .ok_or("agent の文字列長がありません。")?
        .try_into()
        .map_err(|_| "agent の文字列長が不正です。")?;
    *offset += 4;
    let length = u32::from_be_bytes(length_bytes) as usize;
    if length > MAX_AGENT_MESSAGE || length > input.len().saturating_sub(*offset) {
        return Err("agent の文字列が大きいか途中で切れています。".into());
    }
    let value = input[*offset..*offset + length].to_vec();
    *offset += length;
    Ok(value)
}

pub fn handle_immediate(
    message: &[u8],
    unlocked: bool,
    identities: &[AgentIdentity],
) -> Result<Vec<u8>, String> {
    if message != [SSH2_AGENTC_REQUEST_IDENTITIES] {
        return Err("すぐ答える要求ではありません。".into());
    }
    let visible = if unlocked { identities } else { &[] };
    let mut output = vec![SSH2_AGENT_IDENTITIES_ANSWER];
    output.extend_from_slice(&(visible.len() as u32).to_be_bytes());
    for identity in visible {
        push_string(&mut output, &identity.public_blob);
        push_string(&mut output, identity.title.as_bytes());
    }
    Ok(output)
}

pub fn parse_sign_request(message: &[u8]) -> Result<ParsedSignRequest, String> {
    if message.first() != Some(&SSH2_AGENTC_SIGN_REQUEST) {
        return Err("署名の要求ではありません。".into());
    }
    let mut offset = 1;
    let public_blob = read_string(message, &mut offset)?;
    let data = read_string(message, &mut offset)?;
    let flags = u32::from_be_bytes(
        message
            .get(offset..offset + 4)
            .ok_or("署名方式の指定がありません。")?
            .try_into()
            .map_err(|_| "署名方式の指定が不正です。")?,
    );
    offset += 4;
    if flags != 0 || offset != message.len() {
        return Err("Ed25519 で使えない署名方式です。".into());
    }
    Ok(ParsedSignRequest { public_blob, data })
}

pub(crate) fn frame(payload: &[u8]) -> Vec<u8> {
    let mut output = (payload.len() as u32).to_be_bytes().to_vec();
    output.extend_from_slice(payload);
    output
}

fn status(shared: &Shared) -> AgentStatus {
    let inner = shared.inner.lock().expect("ssh agent state");
    AgentStatus {
        enabled: inner.enabled,
        running: shared.running.load(Ordering::SeqCst),
        pipe_conflict: inner.pipe_conflict,
        message: inner.message.clone(),
    }
}

fn reject_pending(inner: &mut Inner) {
    inner.pending.clear();
    for (_, sender) in inner.responders.drain() {
        let _ = sender.send(None);
    }
}

#[tauri::command]
pub fn ssh_agent_configure(
    state: tauri::State<'_, SshAgentState>,
    enabled: bool,
    unlocked: bool,
    identities: Vec<AgentIdentityInput>,
) -> Result<AgentStatus, String> {
    let decoded = if enabled && unlocked {
        identities
            .into_iter()
            .map(|identity| {
                Ok(AgentIdentity {
                    key_id: identity.key_id,
                    title: identity.title,
                    public_blob: BASE64
                        .decode(identity.public_blob_base64.as_bytes())
                        .map_err(|_| "公開鍵の形式が不正です。")?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?
    } else {
        Vec::new()
    };
    {
        let mut inner = state
            .0
            .inner
            .lock()
            .map_err(|_| "SSH agent の状態を読めません。")?;
        inner.enabled = enabled;
        inner.unlocked = unlocked;
        inner.identities = decoded;
        if !enabled || !unlocked {
            reject_pending(&mut inner);
        }
        if !enabled {
            inner.message = "切になっています。".into();
            inner.pipe_conflict = false;
        }
    }
    if enabled && !state.0.running.swap(true, Ordering::SeqCst) {
        let shared = state.0.clone();
        std::thread::spawn(move || run_server(shared));
    }
    #[cfg(windows)]
    if !enabled {
        wake_server();
    }
    Ok(status(&state.0))
}

#[tauri::command]
pub fn ssh_agent_status(state: tauri::State<'_, SshAgentState>) -> AgentStatus {
    status(&state.0)
}

#[tauri::command]
pub fn ssh_agent_next_request(
    state: tauri::State<'_, SshAgentState>,
) -> Result<Option<AgentSignRequest>, String> {
    Ok(state
        .0
        .inner
        .lock()
        .map_err(|_| "SSH agent の頼みを読めません。")?
        .pending
        .pop_front())
}

#[tauri::command]
pub fn ssh_agent_respond(
    state: tauri::State<'_, SshAgentState>,
    request_id: String,
    signature_blob_base64: Option<String>,
) -> Result<(), String> {
    let signature = signature_blob_base64
        .map(|value| {
            BASE64
                .decode(value.as_bytes())
                .map_err(|_| "署名結果の形式が不正です。")
        })
        .transpose()?;
    let sender = state
        .0
        .inner
        .lock()
        .map_err(|_| "SSH agent の頼みを読めません。")?
        .responders
        .remove(&request_id)
        .ok_or("署名の頼みは期限切れです。")?;
    sender
        .send(signature)
        .map_err(|_| "署名の相手は待っていません。".into())
}

fn dispatch_sign(shared: &Shared, parsed: ParsedSignRequest, client: &ClientProcess) -> Vec<u8> {
    let process_signature = client.signature();
    let (sender, receiver) = mpsc::channel();
    let request_id;
    {
        let mut inner = shared.inner.lock().expect("ssh agent state");
        if !inner.enabled || !inner.unlocked {
            return vec![SSH2_AGENT_FAILURE];
        }
        let Some(identity) = inner
            .identities
            .iter()
            .find(|identity| identity.public_blob == parsed.public_blob)
            .cloned()
        else {
            return vec![SSH2_AGENT_FAILURE];
        };
        let mut sequence = shared.sequence.lock().expect("ssh agent sequence");
        *sequence += 1;
        request_id = format!("ssh-agent-{}", *sequence);
        inner.pending.push_back(AgentSignRequest {
            request_id: request_id.clone(),
            key_id: identity.key_id,
            key_title: identity.title,
            process_name: client.name.clone(),
            process_path: client
                .path
                .as_deref()
                .map(|path| path.to_string_lossy().into_owned()),
            process_signature,
            data_base64: BASE64.encode(&parsed.data),
        });
        inner.responders.insert(request_id.clone(), sender);
    }
    let answer = receiver.recv_timeout(SIGN_TIMEOUT).ok().flatten();
    shared
        .inner
        .lock()
        .expect("ssh agent state")
        .responders
        .remove(&request_id);
    match answer {
        Some(signature) => {
            let mut payload = vec![SSH2_AGENT_SIGN_RESPONSE];
            push_string(&mut payload, &signature);
            payload
        }
        None => vec![SSH2_AGENT_FAILURE],
    }
}

fn handle_message(shared: &Shared, message: &[u8], client: &ClientProcess) -> Vec<u8> {
    let snapshot = shared.inner.lock().expect("ssh agent state");
    if message.first() == Some(&SSH2_AGENTC_REQUEST_IDENTITIES) {
        return handle_immediate(message, snapshot.unlocked, &snapshot.identities)
            .unwrap_or_else(|_| vec![SSH2_AGENT_FAILURE]);
    }
    drop(snapshot);
    parse_sign_request(message)
        .map(|request| dispatch_sign(shared, request, client))
        .unwrap_or_else(|_| vec![SSH2_AGENT_FAILURE])
}

/// Creates the server end of the agent pipe. `name` is a NUL-terminated UTF-16 pipe path.
#[cfg(windows)]
fn create_agent_pipe(name: &[u16]) -> std::io::Result<std::fs::File> {
    use std::{fs::File, io, os::windows::io::FromRawHandle, ptr::null_mut};
    use windows_sys::Win32::{
        Foundation::{LocalFree, INVALID_HANDLE_VALUE},
        Security::{
            Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1},
            SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX},
        System::Pipes::{
            CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE,
            PIPE_WAIT,
        },
    };
    let logon_sid = crate::passkey_pipe_peer::current_logon_sid()?;
    // OpenSSH opens the pipe with generic read and write rights.
    let sddl: Vec<u16> = format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{})", logon_sid.to_string_lossy())
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(), SDDL_REVISION_1, &mut descriptor, null_mut(),
        )
    } == 0 {
        return Err(io::Error::last_os_error());
    }
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    // Fail if another service owns the name, and accept only local clients.
    let pipe = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            1,
            MAX_AGENT_MESSAGE as u32,
            MAX_AGENT_MESSAGE as u32,
            0,
            &attributes,
        )
    };
    let result = if pipe == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_handle(pipe) })
    };
    unsafe { LocalFree(descriptor) };
    result
}

#[cfg(windows)]
fn run_server(shared: Arc<Shared>) {
    let pipe_name: Vec<u16> = r"\\.\pipe\openssh-ssh-agent"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    run_server_at(shared, &pipe_name, REQUEST_READ_TIMEOUT);
}

#[cfg(windows)]
fn run_server_at(shared: Arc<Shared>, pipe_name: &[u16], request_read_timeout: Duration) {
    use crate::passkey_pipe::PipeReader;
    use std::{
        fs::File,
        io::{Read, Write},
        os::windows::io::AsRawHandle,
        ptr,
        time::Instant,
    };
    use windows_sys::Win32::{
        Foundation::{
            GetLastError, ERROR_ACCESS_DENIED, ERROR_NO_DATA, ERROR_PIPE_CONNECTED,
        },
        System::Pipes::{ConnectNamedPipe, DisconnectNamedPipe},
    };
    let pipe = {
        let mut inner = shared.inner.lock().expect("ssh agent state");
        if !inner.enabled {
            shared.running.store(false, Ordering::SeqCst);
            return;
        }
        let pipe = match create_agent_pipe(pipe_name) {
            Ok(pipe) => pipe,
            Err(error) => {
                inner.pipe_conflict = error.raw_os_error() == Some(ERROR_ACCESS_DENIED as i32);
                inner.message = if inner.pipe_conflict {
                    "Windows の ssh-agent が名前付きパイプを使っています。サービスを止めるまで始めません。".into()
                } else {
                    format!("SSH agent の待ち受けを開始できませんでした。{error}")
                };
                shared.running.store(false, Ordering::SeqCst);
                return;
            }
        };
        inner.pipe_conflict = false;
        inner.message = "SSH agent は待ち受けています。".into();
        pipe
    };
    // Retain ownership of the pipe name when moving from one client to the next.
    let mut inner = loop {
        {
            let inner = shared.inner.lock().expect("ssh agent state");
            if !inner.enabled {
                break inner;
            }
        }
        let handle = pipe.as_raw_handle();
        let result = if unsafe { ConnectNamedPipe(handle, ptr::null_mut()) } != 0 {
            ERROR_PIPE_CONNECTED
        } else {
            unsafe { GetLastError() }
        };
        match result {
            ERROR_PIPE_CONNECTED => {
                serve_client(&shared, &pipe, &client_process(handle), request_read_timeout)
            }
            // A client can open and close the pipe before ConnectNamedPipe runs.
            ERROR_NO_DATA => {}
            _ => break shared.inner.lock().expect("ssh agent state"),
        }
        unsafe { DisconnectNamedPipe(handle) };
    };
    drop(pipe);
    shared.running.store(false, Ordering::SeqCst);
    if inner.enabled {
        inner.message = "SSH agent の接続待ちが終了しました。".into();
    }

    fn serve_client(shared: &Shared, mut pipe: &File, client: &ClientProcess, timeout: Duration) {
        let cancelled = || !shared.inner.lock().expect("ssh agent state").enabled;
        loop {
            // Use a single deadline for the entire request, including its header.
            let mut reader = PipeReader {
                file: pipe,
                deadline: Instant::now() + timeout,
                cancelled: &cancelled,
            };
            let mut header = [0_u8; 4];
            if reader.read_exact(&mut header).is_err() {
                break;
            }
            let length = u32::from_be_bytes(header) as usize;
            if length == 0 || length > MAX_AGENT_MESSAGE {
                let _ = pipe.write_all(&frame(&[SSH2_AGENT_FAILURE]));
                break;
            }
            let mut message = vec![0_u8; length];
            if reader.read_exact(&mut message).is_err() {
                break;
            }
            let response = handle_message(shared, &message, client);
            if pipe.write_all(&frame(&response)).is_err() {
                break;
            }
        }
    }
}

#[cfg(windows)]
fn client_process(pipe: windows_sys::Win32::Foundation::HANDLE) -> ClientProcess {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::{
            Pipes::GetNamedPipeClientProcessId,
            Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
        },
    };
    let mut pid = 0;
    if unsafe { GetNamedPipeClientProcessId(pipe, &mut pid) } == 0 {
        return ClientProcess {
            name: "不明なアプリ".into(),
            path: None,
        };
    }
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return ClientProcess {
            name: format!("PID {pid}"),
            path: None,
        };
    }
    let path = crate::passkey_pipe_peer::process_path(process).ok();
    unsafe {
        CloseHandle(process);
    }
    let name = path
        .as_deref()
        .and_then(std::path::Path::file_name)
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| format!("PID {pid}"));
    ClientProcess { name, path }
}

#[cfg(windows)]
fn executable_signature(path: &std::path::Path) -> ProcessSignature {
    use std::{
        ffi::OsString,
        os::windows::{ffi::OsStringExt, process::CommandExt},
        path::PathBuf,
        process::{Command, Stdio},
        time::Instant,
    };
    use windows_sys::Win32::System::{
        SystemInformation::GetSystemDirectoryW, Threading::CREATE_NO_WINDOW,
    };

    let mut system = [0_u16; 260];
    let length = unsafe { GetSystemDirectoryW(system.as_mut_ptr(), system.len() as u32) } as usize;
    if length == 0 || length >= system.len() {
        return ProcessSignature::Unavailable;
    }
    let powershell = PathBuf::from(OsString::from_wide(&system[..length]))
        .join("WindowsPowerShell")
        .join("v1.0");
    let Ok(mut child) = Command::new(powershell.join("powershell.exe"))
        .args(["-NoProfile", "-NonInteractive", "-Command", r#"
            $ErrorActionPreference = 'Stop'
            switch ((Get-AuthenticodeSignature -LiteralPath $env:KV_AGENT_REQUEST_IMAGE).Status) {
                'Valid' { exit 10 }
                'NotSigned' { exit 11 }
                default { exit 12 }
            }
        "#])
        .env("PSModulePath", powershell.join("Modules"))
        .env("KV_AGENT_REQUEST_IMAGE", path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    else {
        return ProcessSignature::Unavailable;
    };
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return match status.code() {
                    Some(10) => ProcessSignature::Valid,
                    Some(11) => ProcessSignature::Unsigned,
                    Some(12) => ProcessSignature::Unverified,
                    _ => ProcessSignature::Unavailable,
                };
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return ProcessSignature::Unavailable;
            }
        }
    }
}

#[cfg(windows)]
fn wake_server() {
    use std::ptr;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, INVALID_HANDLE_VALUE},
        Storage::FileSystem::{CreateFileW, FILE_GENERIC_READ, FILE_GENERIC_WRITE, OPEN_EXISTING},
    };
    let name: Vec<u16> = r"\\.\pipe\openssh-ssh-agent"
        .encode_utf16()
        .chain(Some(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            0,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if handle != INVALID_HANDLE_VALUE {
        unsafe {
            CloseHandle(handle);
        }
    }
}

#[cfg(not(windows))]
fn run_server(shared: Arc<Shared>) {
    shared.running.store(false, Ordering::SeqCst);
}

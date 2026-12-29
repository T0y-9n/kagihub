use crate::passkey_pipe_peer::{current_logon_sid, verify_installed_peer, VerifiedPeer};
use std::{
    fs::File,
    io::{self, Read, Write},
    os::windows::io::{AsRawHandle, FromRawHandle},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        GetLastError, LocalFree, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING,
        ERROR_PIPE_NOT_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    },
    Security::{
        Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW, SECURITY_ATTRIBUTES,
    },
    Storage::FileSystem::{
        CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
        SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
    },
    System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
        GetNamedPipeServerProcessId, PeekNamedPipe, PIPE_NOWAIT, PIPE_READMODE_BYTE,
        PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_WAIT,
    },
};

const BUFFER_BYTES: u32 = 128 * 1024;
const PIPE_DATA_ACCESS: u32 = 0x0010_0083;

fn pipe_name() -> io::Result<Vec<u16>> {
    let sid = current_logon_sid()?;
    Ok(format!(
        r"\\.\pipe\Ryuko.KeyVault.Passkey.v1.{}",
        sid.to_string_lossy()
    )
    .encode_utf16()
    .chain(Some(0))
    .collect())
}

pub struct PipeServer(File);

impl PipeServer {
    pub fn listen() -> io::Result<Self> {
        Self::listen_at(&pipe_name()?)
    }

    pub(crate) fn listen_at(name: &[u16]) -> io::Result<Self> {
        Self::listen_with_mode(name, PIPE_WAIT, false)
    }

    pub(crate) fn listen_one_shot(name: &[u16]) -> io::Result<Self> {
        Self::listen_with_mode(name, PIPE_NOWAIT, false)
    }

    pub(crate) fn listen_openssh(name: &[u16]) -> io::Result<Self> {
        Self::listen_with_mode(name, PIPE_NOWAIT, true)
    }

    fn listen_with_mode(name: &[u16], mode: u32, openssh: bool) -> io::Result<Self> {
        let sid = current_logon_sid()?;
        // The client needs data access but must not be able to create another server instance.
        // OpenSSH and Node open with generic rights. The one-instance limit still
        // prevents them from adding another listener while this handle is open.
        let access = if openssh { "GRGW".into() } else { format!("{PIPE_DATA_ACCESS:#x}") };
        let sddl: Vec<u16> = format!("D:P(A;;{access};;;{})", sid.to_string_lossy())
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let mut descriptor = null_mut();
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor,
            bInheritHandle: 0,
        };
        let handle = unsafe {
            CreateNamedPipeW(
                name.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | mode | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                BUFFER_BYTES,
                BUFFER_BYTES,
                0,
                &attributes,
            )
        };
        let result = file_from_handle(handle).map(Self);
        unsafe { LocalFree(descriptor) };
        result
    }

    pub fn accept(&self) -> io::Result<(PipeClient<'_>, VerifiedPeer)> {
        let client = self.accept_connection()?;
        let peer = verify_installed_peer(client.pid()?, "key-vault-passkey-provider.exe")?;
        Ok((client, peer))
    }

    pub(crate) fn try_accept_connection(&self) -> io::Result<Option<(PipeClient<'_>, u32)>> {
        let handle = self.0.as_raw_handle();
        if unsafe { ConnectNamedPipe(handle, null_mut()) } == 0 {
            match unsafe { GetLastError() } {
                ERROR_PIPE_LISTENING => return Ok(None),
                ERROR_PIPE_CONNECTED => {}
                error => return Err(io::Error::from_raw_os_error(error as i32)),
            }
        }
        let mut pid = 0;
        if unsafe { GetNamedPipeClientProcessId(handle, &mut pid) } == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_PIPE_NOT_CONNECTED as i32) {
                return Ok(None);
            }
            return Err(error);
        }
        Ok(Some((PipeClient(&self.0), pid)))
    }

    pub(crate) fn accept_connection(&self) -> io::Result<PipeClient<'_>> {
        let handle = self.0.as_raw_handle();
        if unsafe { ConnectNamedPipe(handle, null_mut()) } == 0
            && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED
        {
            return Err(io::Error::last_os_error());
        }
        Ok(PipeClient(&self.0))
    }
}

pub struct PipeClient<'a>(&'a File);

impl Drop for PipeClient<'_> {
    fn drop(&mut self) {
        unsafe { DisconnectNamedPipe(self.0.as_raw_handle()) };
    }
}

impl PipeClient<'_> {
    pub fn file(&self) -> &File {
        self.0
    }

    pub(crate) fn pid(&self) -> io::Result<u32> {
        let mut pid = 0;
        if unsafe { GetNamedPipeClientProcessId(self.0.as_raw_handle(), &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(pid)
    }
}

pub fn connect() -> io::Result<(File, VerifiedPeer)> {
    connect_verified_at(&pipe_name()?)
}

pub(crate) fn connect_verified_at(name: &[u16]) -> io::Result<(File, VerifiedPeer)> {
    let file = connect_at(name)?;
    let mut pid = 0;
    if unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &mut pid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let peer = verify_installed_peer(pid, "key-vault-desktop.exe")?;
    Ok((file, peer))
}

fn connect_at(name: &[u16]) -> io::Result<File> {
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            PIPE_DATA_ACCESS,
            0,
            null(),
            OPEN_EXISTING,
            SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
            null_mut(),
        )
    };
    file_from_handle(handle)
}

fn file_from_handle(handle: HANDLE) -> io::Result<File> {
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}

pub struct PipeReader<'a> {
    pub file: &'a File,
    pub deadline: Instant,
    pub cancelled: &'a dyn Fn() -> bool,
}

pub fn available_bytes(file: &File) -> io::Result<u32> {
    let mut available = 0;
    if unsafe {
        PeekNamedPipe(
            file.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &mut available,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(available)
}

impl Read for PipeReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if buffer.is_empty() {
            return Ok(0);
        }
        loop {
            if (self.cancelled)() || Instant::now() >= self.deadline {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "KagiHub local pipe read ended",
                ));
            }
            let available = available_bytes(self.file)?;
            if available != 0 {
                let count = buffer.len().min(available as usize);
                return self.file.read(&mut buffer[..count]);
            }
            let left = self.deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(left.min(Duration::from_millis(20)));
        }
    }
}

pub fn write_message(file: &File, message: &serde_json::Value) -> io::Result<()> {
    let mut frame = Vec::new();
    crate::passkey_pipe_frame::write_frame(&mut frame, message)?;
    (&mut &*file).write_all(&frame)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::passkey_pipe_frame::read_frame;
    use serde_json::json;

    #[test]
    fn local_pipe_moves_a_bounded_message_and_does_not_allow_another_server() {
        let name: Vec<_> = format!(
            r"\\.\pipe\Ryuko.KeyVault.Passkey.Test.{}",
            rand::random::<u64>()
        )
        .encode_utf16()
        .chain(Some(0))
        .collect();
        let server = PipeServer::listen_at(&name).unwrap();
        assert!(PipeServer::listen_at(&name).is_err());
        let client = connect_at(&name).unwrap();
        let connected = server.accept_connection().unwrap();
        let wanted = json!({ "request_id": "test", "status": "fallback" });
        write_message(&client, &wanted).unwrap();
        let message = read_frame(PipeReader {
            file: connected.file(),
            deadline: Instant::now() + Duration::from_secs(1),
            cancelled: &|| false,
        })
        .unwrap();
        assert_eq!(message, wanted);
        write_message(connected.file(), &wanted).unwrap();
        let response = read_frame(PipeReader {
            file: &client,
            deadline: Instant::now() + Duration::from_secs(1),
            cancelled: &|| false,
        })
        .unwrap();
        assert_eq!(response, wanted);
    }

    #[test]
    fn client_rejects_a_listener_outside_the_installation() {
        let name: Vec<_> = format!(
            r"\\.\pipe\Ryuko.KeyVault.Passkey.Test.{}",
            rand::random::<u64>()
        )
        .encode_utf16()
        .chain(Some(0))
        .collect();
        let _server = PipeServer::listen_at(&name).unwrap();
        assert_eq!(
            connect_verified_at(&name).err().unwrap().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn nonblocking_pipe_waits_for_one_local_client_without_blocking() {
        let name: Vec<_> = format!(
            r"\\.\pipe\Ryuko.KeyVault.OneShot.Test.{}",
            rand::random::<u64>()
        )
        .encode_utf16()
        .chain(Some(0))
        .collect();
        let server = PipeServer::listen_one_shot(&name).unwrap();
        assert!(server.try_accept_connection().unwrap().is_none());
        assert!(PipeServer::listen_one_shot(&name).is_err());
        let client = connect_at(&name).unwrap();
        let (connected, pid) = server.try_accept_connection().unwrap().unwrap();
        assert_eq!(pid, std::process::id());
        let wanted = json!({ "status": "ready" });
        write_message(connected.file(), &wanted).unwrap();
        let response = read_frame(PipeReader {
            file: &client,
            deadline: Instant::now() + Duration::from_secs(1),
            cancelled: &|| false,
        })
        .unwrap();
        assert_eq!(response, wanted);
    }
}

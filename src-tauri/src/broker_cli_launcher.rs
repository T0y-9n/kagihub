use crate::{
    broker, broker_client, broker_startup, os_env,
    passkey_pipe::{connect_verified_at, write_message, PipeReader, PipeServer},
    passkey_pipe_frame::{read_frame, write_frame},
    passkey_pipe_peer::{current_logon_sid, verified_installed_image, verify_protected_path},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io,
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};
use windows_sys::Win32::{Foundation::ERROR_PIPE_BUSY, Storage::FileSystem::FILE_SHARE_READ};

const APP_ID: &str = "key-vault-cli";
const ENGINE_CREDENTIAL: &str = "key-vault-cli-engine";
const LAUNCHER: &str = r"cli\key-vault-cli.exe";
const ADAPTER: &str = r"connectors\code-rei-adapter-host.exe";
const ADAPTER_PAIR_PATH: &str = "/v1/local-mcp/adapter-pairing";
const ENGINE: &str = "key-vault-cli-engine.exe";
const PAIR_PATH: &str = "/v1/local-mcp/cli-pairing";
const IPC_TIMEOUT: Duration = Duration::from_secs(5);

fn pipe_name() -> io::Result<Vec<u16>> {
    let sid = current_logon_sid()?;
    Ok(format!(
        r"\\.\pipe\Ryuko.KeyVault.BrokerBootstrap.v1.{}",
        sid.to_string_lossy()
    )
    .encode_utf16()
    .chain(Some(0))
    .collect())
}

fn read_message(file: &File) -> io::Result<Value> {
    read_frame(PipeReader {
        file,
        deadline: Instant::now() + IPC_TIMEOUT,
        cancelled: &|| false,
    })
}

pub(crate) fn start() {
    std::thread::spawn(|| {
        let Ok(pipe) = pipe_name().and_then(|name| PipeServer::listen_at(&name)) else {
            return;
        };
        loop {
            if serve_once(&pipe).is_err() {
                std::thread::sleep(Duration::from_millis(30));
            }
        }
    });
}

fn serve_once(server: &PipeServer) -> io::Result<()> {
    let connection = server.accept_connection()?;
    let pid = connection.pid()?;
    let cli = verified_installed_image(pid, LAUNCHER).ok();
    let adapter = if cli.is_none() {
        verified_installed_image(pid, ADAPTER).ok()
    } else {
        None
    };
    let host = if cli.is_none() && adapter.is_none() {
        Some(verified_installed_image(pid, "key-vault-desktop.exe")?.0)
    } else {
        None
    };
    let file = connection.file();
    let request = read_message(file)?;
    let _browser;
    let reply = if let Some(host) = host.as_ref() {
        let browser = request["browser"]
            .as_str()
            .ok_or_else(|| io::Error::other("INVALID_REQUEST"))?;
        _browser = crate::broker_native_peer::verify_browser(pid, host, browser)?;
        extension_token()
    } else if let Some((_, path)) = cli.as_ref() {
        broker_request(&request, path, false)
    } else if let Some((_, path)) = adapter.as_ref() {
        broker_request(&request, path, true)
    } else {
        return Err(io::Error::other("INVALID_REQUEST"));
    };
    let reply = reply.unwrap_or_else(|error| json!({ "error": error }));
    write_message(file, &reply)?;
    if read_message(file)? != json!({ "received": true }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid pairing receipt",
        ));
    }
    Ok(())
}

fn dedicated_cli(launcher: &Path) -> io::Result<Option<PathBuf>> {
    let executable = launcher.with_file_name(ENGINE);
    match std::fs::symlink_metadata(&executable) {
        Ok(_) => {
            verify_protected_path(&executable)?;
            Ok(Some(executable))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

fn executable_digest(path: &Path) -> io::Result<String> {
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(path)?;
    let mut digest = Sha256::new();
    io::copy(&mut file, &mut digest)?;
    Ok(format!("{:x}", digest.finalize()))
}

fn broker_request(request: &Value, path: &Path, adapter: bool) -> Result<Value, &'static str> {
    let status = broker_startup::status()
        .filter(|status| status.owned && status.running)
        .ok_or("START_KEY_VAULT_DESKTOP")?;
    if !adapter && request == &json!({ "operation": "info" }) {
        return Ok(json!({ "brokerPort": status.port }));
    }
    let dedicated = if adapter { None } else { dedicated_cli(path).map_err(|_| "CLI_IDENTITY_UNAVAILABLE")? };
    let path = dedicated.as_deref().unwrap_or(path);
    let pair_path = if adapter { ADAPTER_PAIR_PATH } else { PAIR_PATH };
    let pairing_id = request["pairingId"].as_str();
    let endpoint = match (request["operation"].as_str(), pairing_id) {
        (Some("start"), None) => pair_path.to_owned(),
        (Some("claim"), Some(id))
            if id.len() == 43
                && id
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_') =>
        {
            format!("{pair_path}/claim")
        }
        _ => return Err("INVALID_CLI_PAIRING"),
    };
    let digest = executable_digest(path).map_err(|_| "CLI_IDENTITY_UNAVAILABLE")?;
    let mut identity = json!({ "path": path, "sha256": digest });
    if let Some(id) = pairing_id {
        identity["pairingId"] = json!(id);
    } else if request["showsCode"] == true {
        identity["showsCode"] = json!(true);
    }
    let root = broker::load_or_create_token().map_err(|_| "CLI_PAIRING_UNAVAILABLE")?;
    let body =
        broker_client::authenticated_post(status.port, &root, &endpoint, &identity.to_string())
            .map_err(|_| "CLI_PAIRING_UNAVAILABLE")?;
    let mut reply: Value = serde_json::from_str(&body).map_err(|_| "CLI_PAIRING_UNAVAILABLE")?;
    reply["brokerPort"] = json!(status.port);
    Ok(reply)
}

fn extension_token() -> Result<Value, &'static str> {
    let status = broker_startup::status()
        .filter(|status| status.owned && status.running && status.port == broker::BROKER_PORT)
        .ok_or("START_KEY_VAULT_DESKTOP")?;
    let token = broker::load_or_create_token().map_err(|_| "BROKER_UNAVAILABLE")?;
    let body = broker_client::authenticated_get(status.port, &token, "/v1/auth/extension-token")
        .map_err(|_| "BROKER_UNAVAILABLE")?;
    let answer: Value = serde_json::from_str(&body).map_err(|_| "BROKER_UNAVAILABLE")?;
    let scoped = answer["token"].as_str().ok_or("BROKER_UNAVAILABLE")?;
    if answer["version"] != 2 {
        return Err("BROKER_UNAVAILABLE");
    }
    Ok(json!({ "version": 3, "token": scoped }))
}

pub(crate) fn request_extension_token(browser: &str) -> io::Result<Value> {
    let _browser = crate::broker_native_peer::verify_native_message_pipes(browser)?;
    exchange(json!({ "browser": browser }))
}

pub(crate) fn exchange(request: Value) -> io::Result<Value> {
    let name = pipe_name()?;
    let deadline = Instant::now() + Duration::from_secs(1);
    let (file, _desktop) = loop {
        match connect_verified_at(&name) {
            Ok(connection) => break connection,
            Err(error)
                if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32)
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => return Err(error),
        }
    };
    write_message(&file, &request)?;
    let reply = read_message(&file)?;
    write_message(&file, &json!({ "received": true }))?;
    if let Some(error) = reply["error"].as_str() {
        return Err(io::Error::other(error));
    }
    Ok(reply)
}

pub(crate) fn port(reply: &Value) -> io::Result<u16> {
    reply["brokerPort"]
        .as_u64()
        .and_then(|value| u16::try_from(value).ok())
        .filter(|port| *port != 0)
        .ok_or_else(|| io::Error::other("CLI_PAIRING_UNAVAILABLE"))
}

fn pair() -> io::Result<(u16, Option<String>)> {
    let started = exchange(json!({ "operation": "start", "showsCode": true }))?;
    let broker_port = port(&started)?;
    let id = started["pairingId"]
        .as_str()
        .ok_or_else(|| io::Error::other("CLI_PAIRING_UNAVAILABLE"))?;
    if started["state"] != "APPROVED" {
        eprintln!("{}", crate::ui_text::ui("鍵ハブのデスクトップで CLI の接続を許可してください。", "Allow the CLI to connect in the KagiHub desktop app."));
        if let Some((head, tail)) = started["code"].as_str().and_then(|code| code.split_at_checked(3)) {
            eprintln!("{}", crate::ui_text::ui(
                format!("番号 {head} {tail} が同じ時だけ許可してください。"),
                format!("Allow it only if the number is {head} {tail}."),
            ));
        }
    }
    let deadline = Instant::now() + Duration::from_secs(120);
    while Instant::now() < deadline {
        let reply = exchange(json!({ "operation": "claim", "pairingId": id }))?;
        if port(&reply)? != broker_port {
            return Err(io::Error::other("CLI_PAIRING_UNAVAILABLE"));
        }
        match reply["state"].as_str() {
            Some("APPROVED") => {
                let token = reply["token"]
                    .as_str()
                    .ok_or_else(|| io::Error::other("CLI_PAIRING_UNAVAILABLE"))?;
                return Ok((broker_port, Some(token.to_owned())));
            }
            Some("DENIED") => return Err(io::Error::other("PERMISSION_DENIED")),
            Some("LOCKED") => return Ok((broker_port, None)),
            Some("PENDING_LOCAL_APPROVAL") => std::thread::sleep(Duration::from_millis(500)),
            _ => break,
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "APPROVAL_TIMEOUT"))
}

fn run() -> io::Result<i32> {
    let (_self_peer, launcher) = verified_installed_image(std::process::id(), LAUNCHER)?;
    let cli = launcher
        .parent()
        .ok_or_else(|| io::Error::other("CLI_UPDATE_REQUIRED"))?;
    let base = cli
        .parent()
        .ok_or_else(|| io::Error::other("CLI_UPDATE_REQUIRED"))?;
    let dedicated = dedicated_cli(&launcher)?;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.is_empty() {
        eprintln!("Usage: kv <status|list|get|ssh-probe|https-probe|env-probe>");
        return Ok(1);
    }
    if args[0] == "--help" || args[0] == "-h" {
        println!("kv <status|list|get|ssh-probe|https-probe|env-probe>");
        return Ok(0);
    }

    let broker_port = port(&exchange(json!({ "operation": "info" }))?)?;
    let engine_digest = dedicated.as_deref().map(executable_digest).transpose()?;
    let credential = if engine_digest.is_some() {
        ENGINE_CREDENTIAL
    } else {
        APP_ID
    };
    let saved = broker::load_paired_app_token(credential)
        .ok()
        .flatten()
        .and_then(|saved| match engine_digest.as_deref() {
            Some(digest) => saved
                .split_once(':')
                .filter(|(cached, _)| *cached == digest)
                .map(|(_, token)| token.to_owned()),
            None => Some(saved),
        })
        .filter(|token| broker_client::broker_knows_app_token(broker_port, APP_ID, token));
    let (broker_port, token) = if let Some(token) = saved {
        (broker_port, Some(token))
    } else {
        let (paired_port, token) = pair()?;
        if let Some(token) = &token {
            let saved = match engine_digest {
                Some(digest) => format!("{digest}:{token}"),
                None => token.clone(),
            };
            let _ = broker::store_paired_app_token(credential, &saved);
        }
        (paired_port, token)
    };
    let Some(token) = token else {
        if args[0] == "status" {
            println!(
                "{}",
                if args.iter().any(|arg| arg == "--json") {
                    "{\"status\":\"locked\"}"
                } else {
                    "locked"
                }
            );
            return Ok(0);
        }
        return Err(io::Error::other("VAULT_LOCKED"));
    };
    let mut command = if let Some(engine) = dedicated {
        Command::new(engine)
    } else {
        let runtime = base.join("runtime");
        let node = runtime.join("node.exe");
        let script = cli.join("kv.mjs");
        for path in [&runtime, &node, &script] {
            verify_protected_path(path)?;
        }
        let mut command = Command::new(node);
        command.arg(script);
        command
    };
    os_env::restrict_node_environment(&mut command);
    let mut child = command
        .args(args)
        .env("KEY_VAULT_CLI_FROM_LAUNCHER", "1")
        .stdin(Stdio::piped())
        .spawn()?;
    let sent = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("CLI_UNAVAILABLE"))
        .and_then(|input| write_frame(input, &json!({ "port": broker_port, "token": token })));
    let status = child.wait()?;
    sent?;
    Ok(status.code().unwrap_or(1))
}

pub fn main() -> i32 {
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("{error}");
            match error.to_string().as_str() {
                "VAULT_LOCKED" => 2,
                "PERMISSION_DENIED" | "APPROVAL_TIMEOUT" => 4,
                "START_KEY_VAULT_DESKTOP" => 5,
                _ => 1,
            }
        }
    }
}

//! Automatic encrypted backup: writes a `.kvault` the page already built into the folder the
//! user picked, then removes the oldest files of this module's own name shape.
//!
//! The page hands over only the ciphertext backup (encrypted envelopes, wrapped keys and the
//! manifest hash). Nothing here can decrypt it, and no vault secret enters Rust (§25.10).
//! Only window `invoke` reaches these commands; the broker and MCP have no route.
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
};
use tauri::{AppHandle, WebviewWindow};
use tauri_plugin_dialog::DialogExt;

const PREFIX: &str = "key-vault-auto-";
const SUFFIX: &str = ".kvault";
/// A backup larger than this is not a Key Vault backup (sync envelopes are capped at 10 MB each).
const MAX_CONTENTS_BYTES: usize = 64 * 1024 * 1024;
const MAX_KEEP: usize = 100;
const SAVED_PREFIX: &str = "key-vault-save-";
static SAVED_WRITER: Mutex<()> = Mutex::new(());

fn saved_name(name: &str) -> Option<(&str, &str)> {
    let body = name.strip_prefix(SAVED_PREFIX)?.strip_suffix(SUFFIX)?;
    if !body.is_ascii() || body.len() != 144 {
        return None;
    }
    let namespace = &body[..64];
    let stamp = &body[65..85];
    let sequence = &body[86..102];
    let day = &body[103..111];
    let id = &body[112..];
    let hex = |value: &str| {
        value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    if [64, 85, 102, 111]
        .iter()
        .any(|&index| body.as_bytes()[index] != b'-')
        || !hex(namespace)
        || !hex(id)
        || !sequence.bytes().all(|b| b.is_ascii_digit())
        || !day.bytes().all(|b| b.is_ascii_digit())
        || !is_auto_backup_name(&format!("{PREFIX}{stamp}{SUFFIX}"))
    {
        return None;
    }
    Some((namespace, day))
}

fn backup_namespace(contents: &str) -> Option<String> {
    let value: serde_json::Value = serde_json::from_str(contents).ok()?;
    if value.get("format")?.as_str()? != "key-vault-backup" || value.get("version")?.as_u64()? != 1
    {
        return None;
    }
    let metadata = value.get("metadata")?;
    let spaces = metadata.get("spaceIds")?;
    let identity = [
        metadata.get("organizationId")?.as_str()?,
        metadata.get("userId")?.as_str()?,
        spaces.get("shared")?.as_str()?,
        spaces.get("personal")?.as_str()?,
    ];
    Some(format!(
        "{:x}",
        Sha256::digest(serde_json::to_vec(&identity).ok()?)
    ))
}

#[derive(Debug, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BackupWriteResult {
    pub saved_path: PathBuf,
    pub cleanup_failures: usize,
    pub cleanup_scan_failed: bool,
}

fn finish_backup(saved_path: PathBuf, cleanup: std::io::Result<usize>) -> BackupWriteResult {
    BackupWriteResult {
        saved_path,
        cleanup_scan_failed: cleanup.is_err(),
        cleanup_failures: cleanup.unwrap_or_default(),
    }
}

fn removal_failed(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_file() => {
            fs::remove_file(path).is_err_and(|error| error.kind() != std::io::ErrorKind::NotFound)
        }
        Ok(_) => false,
        Err(error) => error.kind() != std::io::ErrorKind::NotFound,
    }
}

pub fn write_saved_backup(
    folder: &Path,
    file_name: &str,
    contents: &str,
) -> Result<BackupWriteResult, String> {
    let (vault, _) = saved_name(file_name).ok_or("AUTO_BACKUP_NAME_INVALID")?;
    let folder = checked_folder(folder)?;
    if contents.len() > MAX_CONTENTS_BYTES || backup_namespace(contents).as_deref() != Some(vault) {
        return Err("AUTO_BACKUP_CONTENTS_INVALID".into());
    }
    let _guard = SAVED_WRITER
        .lock()
        .map_err(|_| "AUTO_BACKUP_WRITE_FAILED")?;
    let target = folder.join(file_name);
    match fs::symlink_metadata(&target) {
        Ok(metadata)
            if metadata.file_type().is_file()
                && metadata.len() == contents.len() as u64
                && fs::read(&target).is_ok_and(|stored| stored == contents.as_bytes()) => {}
        Ok(_) => return Err("AUTO_BACKUP_WRITE_FAILED".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let partial = folder.join(format!(
                ".{file_name}.{:032x}.partial",
                rand::random::<u128>()
            ));
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&partial)
                .map_err(|_| "AUTO_BACKUP_WRITE_FAILED")?;
            let written = file
                .write_all(contents.as_bytes())
                .and_then(|_| file.sync_all());
            drop(file);
            let renamed = written.and_then(|_| fs::rename(&partial, &target));
            if renamed.is_err() {
                let _ = fs::remove_file(&partial);
                return Err("AUTO_BACKUP_WRITE_FAILED".into());
            }
        }
        Err(_) => return Err("AUTO_BACKUP_WRITE_FAILED".into()),
    }
    Ok(finish_backup(target, prune_saved_backups(&folder, vault)))
}

fn prune_saved_backups(folder: &Path, vault: &str) -> std::io::Result<usize> {
    let mut names = Vec::new();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        if !entry.file_type()?.is_file() {
            continue;
        }
        if let Ok(name) = entry.file_name().into_string() {
            if let Some((namespace, day)) = saved_name(&name) {
                if namespace == vault && entry.metadata()?.len() <= MAX_CONTENTS_BYTES as u64 {
                    let bytes = fs::read(entry.path())?;
                    if std::str::from_utf8(&bytes)
                        .ok()
                        .and_then(backup_namespace)
                        .as_deref()
                        == Some(vault)
                    {
                        names.push((name.clone(), day.to_owned()));
                    }
                }
            }
        }
    }
    names.sort_unstable_by(|left, right| right.cmp(left));
    let mut last_per_day = BTreeMap::new();
    for (index, (_, day)) in names.iter().enumerate() {
        last_per_day.entry(day).or_insert(index);
    }
    let retained_days: Vec<_> = last_per_day.values().rev().take(3).copied().collect();
    let failures = names
        .iter()
        .enumerate()
        .skip(3)
        .filter(|(index, (name, _))| {
            !retained_days.contains(index) && removal_failed(&folder.join(name))
        })
        .count();
    Ok(failures)
}

#[tauri::command]
pub async fn auto_backup_write_saved(
    folder: String,
    file_name: String,
    contents: String,
) -> Result<BackupWriteResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        write_saved_backup(Path::new(&folder), &file_name, &contents)
    })
    .await
    .map_err(|_| "AUTO_BACKUP_WRITE_FAILED".to_string())?
}

/// `key-vault-auto-YYYYMMDD-HHMMSS-mmmZ.kvault` only. Separators, dots and drive letters
/// cannot appear, so an accepted name always stays inside the folder it is joined to.
pub fn is_auto_backup_name(name: &str) -> bool {
    let Some(stamp) = name
        .strip_prefix(PREFIX)
        .and_then(|rest| rest.strip_suffix(SUFFIX))
    else {
        return false;
    };
    let bytes = stamp.as_bytes();
    bytes.len() == 20
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 15 => *byte == b'-',
            19 => *byte == b'Z',
            _ => byte.is_ascii_digit(),
        })
}

fn checked_folder(folder: &Path) -> Result<PathBuf, String> {
    if !folder.is_absolute() {
        return Err("AUTO_BACKUP_FOLDER_INVALID".into());
    }
    let canonical =
        fs::canonicalize(folder).map_err(|_| "AUTO_BACKUP_FOLDER_INVALID".to_string())?;
    if !canonical.is_dir() {
        return Err("AUTO_BACKUP_FOLDER_INVALID".into());
    }
    Ok(canonical)
}

/// Only the encrypted backup format is written; anything else (a decrypted document, an
/// arbitrary payload) is refused before touching the folder.
fn check_contents(contents: &str) -> Result<(), String> {
    if contents.is_empty() || contents.len() > MAX_CONTENTS_BYTES {
        return Err("AUTO_BACKUP_CONTENTS_INVALID".into());
    }
    let value: serde_json::Value =
        serde_json::from_str(contents).map_err(|_| "AUTO_BACKUP_CONTENTS_INVALID".to_string())?;
    if value.get("format").and_then(|format| format.as_str()) != Some("key-vault-backup") {
        return Err("AUTO_BACKUP_CONTENTS_INVALID".into());
    }
    Ok(())
}

/// Writes one backup and prunes older ones. Returns the names it removed (oldest first).
pub fn write_auto_backup(
    folder: &Path,
    file_name: &str,
    contents: &str,
    keep: usize,
) -> Result<BackupWriteResult, String> {
    if !is_auto_backup_name(file_name) {
        return Err("AUTO_BACKUP_NAME_INVALID".into());
    }
    if keep == 0 || keep > MAX_KEEP {
        return Err("AUTO_BACKUP_KEEP_INVALID".into());
    }
    let folder = checked_folder(folder)?;
    check_contents(contents)?;
    let target = folder.join(file_name);
    if target.parent() != Some(folder.as_path()) {
        return Err("AUTO_BACKUP_NAME_INVALID".into());
    }
    // Write beside the target under a name the pruning never matches, then rename, so a crash
    // cannot leave a half-written file that looks like a finished backup.
    let partial = folder.join(format!(".{file_name}.partial"));
    let written = (|| -> std::io::Result<()> {
        let mut file = fs::File::create(&partial)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&partial, &target)
    })();
    if written.is_err() {
        let _ = fs::remove_file(&partial);
        return Err("AUTO_BACKUP_WRITE_FAILED".into());
    }
    Ok(finish_backup(target, prune(&folder, keep)))
}

fn prune(folder: &Path, keep: usize) -> std::io::Result<usize> {
    let mut names = Vec::new();
    for entry in fs::read_dir(folder)? {
        let entry = entry?;
        if let Ok(name) = entry.file_name().into_string() {
            if is_auto_backup_name(&name) && entry.file_type()?.is_file() {
                names.push(name);
            }
        }
    }
    // The UTC stamp makes the name order the time order.
    names.sort_unstable();
    let excess = names.len().saturating_sub(keep);
    Ok(names
        .into_iter()
        .take(excess)
        .filter(|name| removal_failed(&folder.join(name)))
        .count())
}

#[tauri::command]
pub async fn auto_backup_pick_folder(window: WebviewWindow) -> Result<Option<String>, String> {
    let Some(selected) = window
        .dialog()
        .file()
        .set_parent(&window)
        .blocking_pick_folder()
    else {
        return Ok(None);
    };
    let path = selected
        .into_path()
        .map_err(|_| "AUTO_BACKUP_FOLDER_INVALID".to_string())?;
    // Checked here, but the path the user picked is returned as is (canonical Windows paths
    // carry a `\\?\` prefix that is noise in the settings window).
    checked_folder(&path)?;
    path.to_str()
        .map(|value| Some(value.to_string()))
        .ok_or_else(|| "AUTO_BACKUP_FOLDER_INVALID".to_string())
}

#[tauri::command]
pub async fn auto_backup_write(
    folder: String,
    file_name: String,
    contents: String,
    keep: usize,
) -> Result<BackupWriteResult, String> {
    tauri::async_runtime::spawn_blocking(move || {
        write_auto_backup(Path::new(&folder), &file_name, &contents, keep)
    })
    .await
    .map_err(|_| "AUTO_BACKUP_WRITE_FAILED".to_string())?
}

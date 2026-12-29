use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};
use tauri::{AppHandle, Manager, WebviewWindow};
use tauri_plugin_dialog::DialogExt;

const REFERENCE_FILE: &str = "remembered-key-file.json";
const MAX_KEY_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct RememberedReference {
    path: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RememberedKeyFile {
    name: String,
    contents: String,
}

fn reference_path(app: &AppHandle) -> Result<PathBuf, String> {
    app.path()
        .app_local_data_dir()
        .map(|directory| directory.join(REFERENCE_FILE))
        .map_err(|_| "KEY_FILE_REFERENCE_UNAVAILABLE".to_string())
}

fn read_key_file(path: &Path) -> Result<RememberedKeyFile, String> {
    if !path.is_absolute()
        || path
            .extension()
            .and_then(|value| value.to_str())
            .map(|value| value.eq_ignore_ascii_case("kvkey"))
            != Some(true)
    {
        return Err("KEY_FILE_PATH_INVALID".into());
    }
    let metadata = fs::metadata(path).map_err(|_| "KEY_FILE_NOT_FOUND".to_string())?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_KEY_FILE_BYTES {
        return Err("KEY_FILE_INVALID".into());
    }
    let contents = fs::read_to_string(path).map_err(|_| "KEY_FILE_UNREADABLE".to_string())?;
    serde_json::from_str::<serde_json::Value>(&contents)
        .map_err(|_| "KEY_FILE_INVALID".to_string())?;
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| "KEY_FILE_NAME_INVALID".to_string())?;
    Ok(RememberedKeyFile {
        name: name.to_string(),
        contents,
    })
}

fn save_reference(app: &AppHandle, path: &Path) -> Result<(), String> {
    let reference_path = reference_path(app)?;
    let directory = reference_path
        .parent()
        .ok_or_else(|| "KEY_FILE_REFERENCE_UNAVAILABLE".to_string())?;
    fs::create_dir_all(directory).map_err(|_| "KEY_FILE_REFERENCE_UNAVAILABLE".to_string())?;
    let path = path
        .to_str()
        .ok_or_else(|| "KEY_FILE_PATH_INVALID".to_string())?;
    let bytes = serde_json::to_vec(&RememberedReference {
        path: path.to_string(),
    })
    .map_err(|_| "KEY_FILE_REFERENCE_UNAVAILABLE".to_string())?;
    fs::write(reference_path, bytes).map_err(|_| "KEY_FILE_REFERENCE_UNAVAILABLE".to_string())
}

/// Where the picker opens: beside the key file used last, otherwise Downloads, where a new one is saved.
fn starting_folder(remembered: Option<&Path>, downloads: Option<PathBuf>) -> Option<PathBuf> {
    remembered
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .into_iter()
        .chain(downloads)
        .find(|folder| folder.is_dir())
}

fn remembered_path(app: &AppHandle) -> Option<PathBuf> {
    let bytes = fs::read(reference_path(app).ok()?).ok()?;
    let reference: RememberedReference = serde_json::from_slice(&bytes).ok()?;
    Some(PathBuf::from(reference.path))
}

#[tauri::command]
pub async fn pick_and_remember_key_file(
    app: AppHandle,
    window: WebviewWindow,
) -> Result<Option<RememberedKeyFile>, String> {
    // Without a parent the picker drops behind the app at the first click, and the app looks frozen.
    let mut picker = app
        .dialog()
        .file()
        .set_parent(&window)
        .add_filter("KagiHub key file", &["kvkey"]);
    if let Some(folder) = starting_folder(
        remembered_path(&app).as_deref(),
        app.path().download_dir().ok(),
    ) {
        picker = picker.set_directory(folder);
    }
    let selected = picker.blocking_pick_file();
    let Some(selected) = selected else {
        return Ok(None);
    };
    let path = selected
        .into_path()
        .map_err(|_| "KEY_FILE_PATH_INVALID".to_string())?;
    let loaded = read_key_file(&path)?;
    save_reference(&app, &path)?;
    Ok(Some(loaded))
}

#[tauri::command]
pub fn load_remembered_key_file(app: AppHandle) -> Result<Option<RememberedKeyFile>, String> {
    let reference_path = reference_path(&app)?;
    if !reference_path.exists() {
        return Ok(None);
    }
    let bytes =
        fs::read(reference_path).map_err(|_| "KEY_FILE_REFERENCE_UNAVAILABLE".to_string())?;
    let reference: RememberedReference =
        serde_json::from_slice(&bytes).map_err(|_| "KEY_FILE_REFERENCE_INVALID".to_string())?;
    read_key_file(Path::new(&reference.path)).map(Some)
}

#[cfg(test)]
mod tests {
    use super::{read_key_file, starting_folder};
    use std::{fs, path::PathBuf};

    #[test]
    fn rejects_non_key_file_paths() {
        assert_eq!(
            read_key_file(&PathBuf::from("relative.kvkey")).unwrap_err(),
            "KEY_FILE_PATH_INVALID"
        );
        let path = std::env::temp_dir().join("key-vault-remembered-key-file.txt");
        fs::write(&path, "{}").unwrap();
        assert_eq!(read_key_file(&path).unwrap_err(), "KEY_FILE_PATH_INVALID");
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn the_picker_opens_beside_the_last_key_file_or_in_downloads() {
        let root = tempfile::tempdir().unwrap();
        let (keys, downloads) = (root.path().join("keys"), root.path().join("downloads"));
        fs::create_dir(&keys).unwrap();
        fs::create_dir(&downloads).unwrap();
        let last = keys.join("mine.kvkey");
        assert_eq!(
            starting_folder(Some(&last), Some(downloads.clone())),
            Some(keys.clone())
        );
        assert_eq!(
            starting_folder(None, Some(downloads.clone())),
            Some(downloads.clone())
        );
        let unplugged = root.path().join("gone").join("mine.kvkey");
        assert_eq!(
            starting_folder(Some(&unplugged), Some(downloads.clone())),
            Some(downloads)
        );
        assert_eq!(starting_folder(None, None), None);
    }
}

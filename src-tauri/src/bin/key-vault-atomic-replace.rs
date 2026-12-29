use std::env;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::path::{Component, Path, PathBuf};

#[cfg(not(windows))]
use std::fs::File;

#[cfg(windows)]
use std::os::windows::ffi::OsStrExt;
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    MoveFileExW, ReplaceFileW, FILE_ATTRIBUTE_REPARSE_POINT, MOVEFILE_WRITE_THROUGH,
    REPLACEFILE_WRITE_THROUGH,
};

fn invalid(message: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidInput, message)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReplaceMode {
    Create,
    Replace,
}

#[cfg(windows)]
fn has_dot_component(path: &Path) -> bool {
    let mut component = Vec::new();
    for unit in path.as_os_str().encode_wide() {
        if unit == b'\\' as u16 || unit == b'/' as u16 {
            if component == [b'.' as u16] || component == [b'.' as u16, b'.' as u16] {
                return true;
            }
            component.clear();
        } else {
            component.push(unit);
        }
    }
    component == [b'.' as u16] || component == [b'.' as u16, b'.' as u16]
}

#[cfg(not(windows))]
fn has_dot_component(path: &Path) -> bool {
    path.to_string_lossy()
        .split('/')
        .any(|component| component == "." || component == "..")
}

fn require_absolute_clean(path: &Path) -> std::io::Result<()> {
    if !path.is_absolute() {
        return Err(invalid("all paths must be absolute"));
    }
    // Path::components() normalizes an embedded `.` away before exposing it.
    // Inspect the original platform representation so caller-supplied dot
    // components cannot become equivalent to an accepted clean path.
    if has_dot_component(path) {
        return Err(invalid("dot path components are forbidden"));
    }
    Ok(())
}

fn is_reparse(metadata: &fs::Metadata) -> bool {
    if metadata.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    }
    #[cfg(not(windows))]
    false
}

fn reject_reparse_chain(path: &Path, allow_missing_leaf: bool) -> std::io::Result<()> {
    let mut current = PathBuf::new();
    let last = path.components().count().saturating_sub(1);
    for (index, component) in path.components().enumerate() {
        current.push(component.as_os_str());
        if matches!(component, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        match fs::symlink_metadata(&current) {
            Ok(metadata) if is_reparse(&metadata) => {
                return Err(invalid("symlink and reparse paths are forbidden"));
            }
            Ok(_) => {}
            Err(error)
                if allow_missing_leaf
                    && index == last
                    && error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn is_canonical_uuid(name: &str) -> bool {
    name.len() == 36
        && name.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte),
        })
        && name != "00000000-0000-0000-0000-000000000000"
}

fn validate_temp_name(source: &Path, target: &Path) -> std::io::Result<()> {
    let target_name = target
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| invalid("target file name must be UTF-8"))?;
    if !is_canonical_uuid(target_name) {
        return Err(invalid(
            "target must be a canonical non-nil correlation UUID",
        ));
    }
    let source_name = source
        .file_name()
        .and_then(|value| value.to_str())
        .ok_or_else(|| invalid("source file name must be UTF-8"))?;
    let middle = source_name
        .strip_prefix(&format!(".{target_name}."))
        .and_then(|value| value.strip_suffix(".tmp"))
        .ok_or_else(|| invalid("source is not the target's signing-state temp file"))?;
    let mut parts = middle.split('.');
    let pid = parts.next().unwrap_or_default();
    let nonce = parts.next().unwrap_or_default();
    if parts.next().is_some()
        || pid.is_empty()
        || !pid.bytes().all(|byte| byte.is_ascii_digit())
        || nonce.len() != 16
        || !nonce
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid("source temp identity is invalid"));
    }
    Ok(())
}

fn validate_paths(
    root: &Path,
    source: &Path,
    target: &Path,
    mode: ReplaceMode,
) -> std::io::Result<PathBuf> {
    for path in [root, source, target] {
        require_absolute_clean(path)?;
    }
    reject_reparse_chain(root, false)?;
    reject_reparse_chain(source, false)?;
    reject_reparse_chain(target, mode == ReplaceMode::Create)?;

    let canonical_root = fs::canonicalize(root)?;
    if !fs::metadata(&canonical_root)?.is_dir() {
        return Err(invalid("state root must be a directory"));
    }
    let canonical_source = fs::canonicalize(source)?;
    if !fs::metadata(&canonical_source)?.is_file() {
        return Err(invalid("source must be a regular file"));
    }
    let source_parent = canonical_source
        .parent()
        .ok_or_else(|| invalid("source has no parent"))?;
    let target_parent = target
        .parent()
        .ok_or_else(|| invalid("target has no parent"))?;
    let canonical_target_parent = fs::canonicalize(target_parent)?;
    if source_parent != canonical_root || canonical_target_parent != canonical_root {
        return Err(invalid(
            "source and target must be direct children of the same state root",
        ));
    }
    if source == target {
        return Err(invalid("source and target must differ"));
    }
    validate_temp_name(source, target)?;
    match mode {
        ReplaceMode::Create if target.exists() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "create-only target already exists",
            ));
        }
        ReplaceMode::Replace if !target.exists() => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "replace target is missing",
            ));
        }
        _ => {}
    }
    Ok(canonical_root)
}

#[cfg(windows)]
fn replace(source: &Path, target: &Path, _root: &Path, mode: ReplaceMode) -> std::io::Result<()> {
    let source_wide: Vec<u16> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let target_wide: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
    let result = unsafe {
        match mode {
            ReplaceMode::Replace => ReplaceFileW(
                target_wide.as_ptr(),
                source_wide.as_ptr(),
                std::ptr::null(),
                REPLACEFILE_WRITE_THROUGH,
                std::ptr::null(),
                std::ptr::null(),
            ),
            ReplaceMode::Create => MoveFileExW(
                source_wide.as_ptr(),
                target_wide.as_ptr(),
                MOVEFILE_WRITE_THROUGH,
            ),
        }
    };
    if result == 0 {
        if mode == ReplaceMode::Create && target.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "create-only target already exists",
            ));
        }
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(windows))]
fn replace(source: &Path, target: &Path, root: &Path, mode: ReplaceMode) -> std::io::Result<()> {
    match mode {
        ReplaceMode::Create => {
            fs::hard_link(source, target)?;
            fs::remove_file(source)?;
        }
        ReplaceMode::Replace => fs::rename(source, target)?,
    }
    File::open(root)?.sync_all()
}

fn atomic_replace(
    root: &Path,
    source: &Path,
    target: &Path,
    mode: ReplaceMode,
) -> std::io::Result<()> {
    let canonical_root = validate_paths(root, source, target, mode)?;
    let source_file = OpenOptions::new().write(true).open(source)?;
    source_file.sync_all()?;
    drop(source_file);
    replace(source, target, &canonical_root, mode)
}

fn parse_args(
    args: impl IntoIterator<Item = OsString>,
) -> std::io::Result<(PathBuf, PathBuf, PathBuf, ReplaceMode)> {
    let args: Vec<OsString> = args.into_iter().collect();
    if args.len() != 8
        || args[0] != "--state-root"
        || args[2] != "--source"
        || args[4] != "--target"
        || args[6] != "--mode"
    {
        return Err(invalid(
            "usage: --state-root ABS --source ABS --target ABS --mode create|replace",
        ));
    }
    let mode = match args[7].to_str() {
        Some("create") => ReplaceMode::Create,
        Some("replace") => ReplaceMode::Replace,
        _ => return Err(invalid("mode must be create or replace")),
    };
    Ok((
        PathBuf::from(&args[1]),
        PathBuf::from(&args[3]),
        PathBuf::from(&args[5]),
        mode,
    ))
}

fn run() -> std::io::Result<()> {
    let (root, source, target, mode) = parse_args(env::args_os().skip(1))?;
    atomic_replace(&root, &source, &target, mode)
}

fn main() {
    if let Err(error) = run() {
        eprintln!("key-vault atomic replace failed: {error}");
        std::process::exit(if error.kind() == std::io::ErrorKind::AlreadyExists {
            3
        } else {
            1
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn workspace() -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            env::temp_dir().join(format!("kv-atomic-replace-{}-{nonce}", std::process::id()));
        fs::create_dir(&root).unwrap();
        root
    }

    #[test]
    fn replaces_only_the_matching_temp_in_the_exact_root() {
        let root = workspace();
        let target = root.join("0192f3a1-7c4d-4e21-9b8a-1f2e3d4c5b6a");
        let source = root.join(".0192f3a1-7c4d-4e21-9b8a-1f2e3d4c5b6a.123.0123456789abcdef.tmp");
        fs::write(&target, b"old").unwrap();
        fs::write(&source, b"new").unwrap();
        atomic_replace(&root, &source, &target, ReplaceMode::Replace).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert!(!source.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn creates_a_new_target_with_write_through_move() {
        let root = workspace();
        let target = root.join("0192f3a1-7c4d-4e21-9b8a-1f2e3d4c5b6a");
        let source = root.join(".0192f3a1-7c4d-4e21-9b8a-1f2e3d4c5b6a.123.0123456789abcdef.tmp");
        fs::write(&source, b"new").unwrap();
        atomic_replace(&root, &source, &target, ReplaceMode::Create).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
        assert!(!source.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn create_mode_never_overwrites_a_concurrent_winner() {
        let root = workspace();
        let target = root.join("0192f3a1-7c4d-4e21-9b8a-1f2e3d4c5b6a");
        let source = root.join(".0192f3a1-7c4d-4e21-9b8a-1f2e3d4c5b6a.123.0123456789abcdef.tmp");
        fs::write(&target, b"winner").unwrap();
        fs::write(&source, b"loser").unwrap();
        let error = atomic_replace(&root, &source, &target, ReplaceMode::Create).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&target).unwrap(), b"winner");
        assert_eq!(fs::read(&source).unwrap(), b"loser");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn replace_mode_never_recreates_a_missing_durable_record() {
        let root = workspace();
        let target = root.join("0192f3a1-7c4d-4e21-9b8a-1f2e3d4c5b6a");
        let source = root.join(".0192f3a1-7c4d-4e21-9b8a-1f2e3d4c5b6a.123.0123456789abcdef.tmp");
        fs::write(&source, b"new").unwrap();
        let error = atomic_replace(&root, &source, &target, ReplaceMode::Replace).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound);
        assert!(!target.exists());
        assert_eq!(fs::read(&source).unwrap(), b"new");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_relative_and_outside_targets() {
        let root = workspace();
        let target = root.join("0192f3a1-7c4d-4e21-9b8a-1f2e3d4c5b6a");
        let source = root.join(".0192f3a1-7c4d-4e21-9b8a-1f2e3d4c5b6a.123.0123456789abcdef.tmp");
        fs::write(&source, b"new").unwrap();
        assert!(
            validate_paths(Path::new("relative"), &source, &target, ReplaceMode::Create).is_err()
        );
        assert!(validate_paths(
            &root,
            &source,
            &env::temp_dir().join(target.file_name().unwrap()),
            ReplaceMode::Create,
        )
        .is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_dot_components_before_path_normalization() {
        let root = workspace();
        let clean = root.display().to_string();
        let dot = if cfg!(windows) {
            PathBuf::from(format!(r"{clean}\."))
        } else {
            PathBuf::from(format!("{clean}/."))
        };
        let parent = if cfg!(windows) {
            PathBuf::from(format!(r"{clean}\child\.."))
        } else {
            PathBuf::from(format!("{clean}/child/.."))
        };
        assert!(require_absolute_clean(&dot).is_err());
        assert!(require_absolute_clean(&parent).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rejects_an_unrelated_source_name() {
        let root = workspace();
        let target = root.join("0192f3a1-7c4d-4e21-9b8a-1f2e3d4c5b6a");
        let source = root.join("unrelated.tmp");
        fs::write(&source, b"new").unwrap();
        assert!(validate_paths(&root, &source, &target, ReplaceMode::Create).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn replacement_failure_preserves_the_old_target() {
        use std::os::windows::fs::OpenOptionsExt;

        let root = workspace();
        let target = root.join("0192f3a1-7c4d-4e21-9b8a-1f2e3d4c5b6a");
        let source = root.join(".0192f3a1-7c4d-4e21-9b8a-1f2e3d4c5b6a.123.0123456789abcdef.tmp");
        fs::write(&target, b"old").unwrap();
        fs::write(&source, b"new").unwrap();
        let locked = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&target)
            .unwrap();
        assert!(atomic_replace(&root, &source, &target, ReplaceMode::Replace).is_err());
        drop(locked);
        assert_eq!(fs::read(&target).unwrap(), b"old");
        assert_eq!(fs::read(&source).unwrap(), b"new");
        fs::remove_dir_all(root).unwrap();
    }
}

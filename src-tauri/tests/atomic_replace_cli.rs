use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

struct Workspace(PathBuf);

impl Workspace {
    fn new() -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root =
            std::env::temp_dir().join(format!("kv-atomic-cli-{}-{nonce}", std::process::id()));
        fs::create_dir(&root).unwrap();
        Self(root)
    }

    fn paths(&self) -> (PathBuf, PathBuf) {
        let name = "0192f3a1-7c4d-4e21-9b8a-1f2e3d4c5b6a";
        (
            self.0.join(format!(".{name}.123.0123456789abcdef.tmp")),
            self.0.join(name),
        )
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!(
                "could not remove test workspace {}: {error}",
                self.0.display()
            );
        }
    }
}

fn command(root: &Path, source: &Path, target: &Path, mode: Option<&str>) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_key-vault-atomic-replace"));
    command
        .arg("--state-root")
        .arg(root)
        .arg("--source")
        .arg(source)
        .arg("--target")
        .arg(target);
    if let Some(mode) = mode {
        command.arg("--mode").arg(mode);
    }
    command
}

fn invoke(root: &Path, source: &Path, target: &Path, mode: Option<&str>) -> Output {
    command(root, source, target, mode).output().unwrap()
}

#[test]
fn create_makes_a_missing_target() {
    let root = Workspace::new();
    let (source, target) = root.paths();
    fs::write(&source, b"new").unwrap();
    let result = invoke(&root.0, &source, &target, Some("create"));
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(&target).unwrap(), b"new");
    assert!(!source.exists());
}

#[test]
fn create_preserves_an_existing_target_and_returns_three() {
    let root = Workspace::new();
    let (source, target) = root.paths();
    fs::write(&source, b"new").unwrap();
    fs::write(&target, b"old").unwrap();
    let result = invoke(&root.0, &source, &target, Some("create"));
    assert_eq!(
        result.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(&target).unwrap(), b"old");
    assert_eq!(fs::read(&source).unwrap(), b"new");
}

#[test]
fn replace_keeps_the_existing_replacement_behavior() {
    let root = Workspace::new();
    let (source, target) = root.paths();
    fs::write(&source, b"new").unwrap();
    fs::write(&target, b"old").unwrap();
    let result = invoke(&root.0, &source, &target, Some("replace"));
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(fs::read(&target).unwrap(), b"new");
    assert!(!source.exists());
}

#[test]
fn concurrent_creates_have_one_winner_without_overwriting_it() {
    let root = Workspace::new();
    let (_, target) = root.paths();
    let mut children = Vec::new();
    for index in 0..8 {
        let source = root.0.join(format!(
            ".0192f3a1-7c4d-4e21-9b8a-1f2e3d4c5b6a.123.{index:016x}.tmp"
        ));
        fs::write(&source, [index as u8]).unwrap();
        children.push(
            command(&root.0, &source, &target, Some("create"))
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap(),
        );
    }
    let codes: Vec<_> = children
        .iter_mut()
        .map(|child| child.wait().unwrap().code())
        .collect();
    assert_eq!(codes.iter().filter(|code| **code == Some(0)).count(), 1);
    assert_eq!(codes.iter().filter(|code| **code == Some(3)).count(), 7);
    let winner = codes.iter().position(|code| *code == Some(0)).unwrap();
    assert_eq!(fs::read(&target).unwrap(), [winner as u8]);
}

#[test]
fn mode_is_required_and_closed() {
    let root = Workspace::new();
    let (source, target) = root.paths();
    fs::write(&source, b"new").unwrap();
    fs::write(&target, b"old").unwrap();
    for mode in [None, Some("overwrite")] {
        let result = invoke(&root.0, &source, &target, mode);
        assert_eq!(result.status.code(), Some(1));
        assert_eq!(fs::read(&target).unwrap(), b"old");
        assert_eq!(fs::read(&source).unwrap(), b"new");
    }
}

// Real-file tests for the automatic backup writer: every test writes into its own
// fresh folder under the system temp directory and removes it afterwards.
use crate::auto_backup::{is_auto_backup_name, write_auto_backup, write_saved_backup};
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};

const BACKUP: &str = r#"{"format":"key-vault-backup","version":1,"spaces":[]}"#;

struct TempFolder(PathBuf);

impl TempFolder {
    fn new() -> Self {
        let bytes: [u8; 8] = rand::random();
        let name: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        let path = std::env::temp_dir().join(format!("kv-auto-backup-{name}"));
        fs::create_dir_all(&path).unwrap();
        TempFolder(path)
    }
}

impl Drop for TempFolder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn name(day: u32, second: u32) -> String {
    format!("key-vault-auto-202612{day:02}-0630{second:02}-000Z.kvault")
}

fn listing(folder: &TempFolder) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(&folder.0)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

#[test]
fn saved_backup_retains_recent_versions_and_each_recent_days_last_version() {
    let folder = TempFolder::new();
    let name = |vault: char, day: u32, second: u32| {
        let namespace = format!(
            "{:x}",
            Sha256::digest(format!(r#"["{vault}","user","shared","personal"]"#))
        );
        format!("key-vault-save-{namespace}-202612{day:02}-0630{second:02}-000Z-{second:016}-202612{day:02}-{:032x}.kvault", day * 100 + second)
    };
    let contents = |vault: char| {
        format!(
            r#"{{"format":"key-vault-backup","version":1,"metadata":{{"organizationId":"{vault}","userId":"user","spaceIds":{{"shared":"shared","personal":"personal"}}}}}}"#
        )
    };
    let other = name('b', 1, 0);
    write_saved_backup(&folder.0, &other, &contents('b')).unwrap();
    let unrelated = name('a', 0, 0);
    fs::write(folder.0.join(&unrelated), "manual").unwrap();
    for day in 1..=4 {
        for second in 0..4 {
            let result =
                write_saved_backup(&folder.0, &name('a', day, second), &contents('a')).unwrap();
            assert_eq!(result.cleanup_failures, 0);
            assert!(!result.cleanup_scan_failed);
        }
    }
    let latest = name('a', 4, 3);
    assert_eq!(
        write_saved_backup(&folder.0, &latest, &contents('a'))
            .unwrap()
            .cleanup_failures,
        0
    );
    let mut expected = vec![
        name('a', 2, 3),
        name('a', 3, 3),
        name('a', 4, 1),
        name('a', 4, 2),
        latest,
        other,
        unrelated,
    ];
    expected.sort();
    assert_eq!(listing(&folder), expected);
}

#[test]
fn recognises_only_its_own_file_names() {
    assert!(is_auto_backup_name(
        "key-vault-auto-20261202-063005-042Z.kvault"
    ));
    assert!(!is_auto_backup_name("key-vault-2026-12-02.kvault"));
    assert!(!is_auto_backup_name(
        "key-vault-auto-20261202-063005-042Z.kvault.txt"
    ));
    assert!(!is_auto_backup_name(
        "key-vault-auto-2026120x-063005-042Z.kvault"
    ));
    assert!(!is_auto_backup_name(
        "..\\key-vault-auto-20261202-063005-042Z.kvault"
    ));
    assert!(!is_auto_backup_name(
        "sub/key-vault-auto-20261202-063005-042Z.kvault"
    ));
}

#[test]
fn writes_the_backup_bytes_into_the_chosen_folder() {
    let folder = TempFolder::new();
    write_auto_backup(&folder.0, &name(2, 5), BACKUP, 10).unwrap();
    assert_eq!(listing(&folder), vec![name(2, 5)]);
    assert_eq!(
        fs::read_to_string(folder.0.join(name(2, 5))).unwrap(),
        BACKUP
    );
}

#[test]
fn keeps_only_the_newest_generations_and_leaves_other_files() {
    let folder = TempFolder::new();
    fs::write(folder.0.join("key-vault-2026-11-01.kvault"), "manual").unwrap();
    fs::write(folder.0.join("notes.txt"), "other").unwrap();
    fs::create_dir(folder.0.join(name(1, 0))).unwrap();
    for day in 3..=9 {
        write_auto_backup(&folder.0, &name(day, 0), BACKUP, 5).unwrap();
    }
    let result = write_auto_backup(&folder.0, &name(10, 0), BACKUP, 5).unwrap();
    assert_eq!(result.cleanup_failures, 0);
    assert!(!result.cleanup_scan_failed);
    let mut expected: Vec<String> = (6..=10).map(|day| name(day, 0)).collect();
    expected.push(name(1, 0));
    expected.push("key-vault-2026-11-01.kvault".into());
    expected.push("notes.txt".into());
    expected.sort();
    assert_eq!(listing(&folder), expected);
    assert!(folder.0.join(name(1, 0)).is_dir());
}

#[cfg(windows)]
#[test]
fn a_locked_old_backup_does_not_hide_that_the_new_backup_was_saved() {
    let folder = TempFolder::new();
    let old = folder.0.join(name(1, 0));
    fs::write(&old, BACKUP).unwrap();
    fs::write(folder.0.join(name(2, 0)), BACKUP).unwrap();
    use std::os::windows::fs::OpenOptionsExt as _;
    let mut options = fs::OpenOptions::new();
    options.read(true).share_mode(0);
    let lock = (fs::OpenOptions::open)(&options, &old).unwrap();
    let new_name = name(3, 0);
    let result = write_auto_backup(&folder.0, &new_name, BACKUP, 1).unwrap();
    drop(lock);

    assert!(result.saved_path.ends_with(&new_name));
    assert_eq!(fs::read_to_string(result.saved_path).unwrap(), BACKUP);
    assert_eq!(result.cleanup_failures, 1);
    assert!(old.is_file());
    assert!(!folder.0.join(name(2, 0)).exists());
}

#[test]
fn refuses_names_that_leave_the_folder() {
    let folder = TempFolder::new();
    let inner = folder.0.join("chosen");
    fs::create_dir(&inner).unwrap();
    for bad in [
        "..\\key-vault-auto-20261202-063005-042Z.kvault",
        "../key-vault-auto-20261202-063005-042Z.kvault",
        "C:\\key-vault-auto-20261202-063005-042Z.kvault",
        "escape.kvault",
    ] {
        assert_eq!(
            write_auto_backup(&inner, bad, BACKUP, 10).unwrap_err(),
            "AUTO_BACKUP_NAME_INVALID"
        );
    }
    assert_eq!(listing(&folder), vec!["chosen".to_string()]);
    assert!(fs::read_dir(&inner).unwrap().next().is_none());
}

#[test]
fn refuses_a_relative_or_missing_folder_and_non_backup_contents() {
    let folder = TempFolder::new();
    assert_eq!(
        write_auto_backup(&PathBuf::from("relative"), &name(2, 0), BACKUP, 10).unwrap_err(),
        "AUTO_BACKUP_FOLDER_INVALID"
    );
    assert_eq!(
        write_auto_backup(&folder.0.join("missing"), &name(2, 0), BACKUP, 10).unwrap_err(),
        "AUTO_BACKUP_FOLDER_INVALID"
    );
    assert_eq!(
        write_auto_backup(&folder.0, &name(2, 0), r#"{"entries":[]}"#, 10).unwrap_err(),
        "AUTO_BACKUP_CONTENTS_INVALID"
    );
    assert_eq!(
        write_auto_backup(&folder.0, &name(2, 0), BACKUP, 0).unwrap_err(),
        "AUTO_BACKUP_KEEP_INVALID"
    );
    assert!(listing(&folder).is_empty());
}

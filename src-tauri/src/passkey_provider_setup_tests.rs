//! Developer Mode is read from this PC's real registry and compared with what reg.exe reports.

use super::*;

#[test]
fn developer_mode_matches_what_reg_exe_reads() {
    let output = Command::new("reg.exe")
        .args(["query", "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\AppModelUnlock", "/v", "AllowDevelopmentWithoutDevLicense"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .expect("run reg.exe");
    let text = String::from_utf8_lossy(&output.stdout);
    let expected = output.status.success() && text.contains("0x1");
    assert_eq!(developer_mode_on(), expected, "reg.exe said: {text}");
}

#[test]
fn powershell_quoting_doubles_single_quotes_only() {
    assert_eq!(quoted(std::path::Path::new(r"C:\Program Files\Key-Vault")), r"'C:\Program Files\Key-Vault'");
    assert_eq!(quoted(std::path::Path::new(r"C:\a'b $x")), r"'C:\a''b $x'");
}

#[test]
fn messages_tell_the_user_the_next_step() {
    assert!(message_for("not_registered", false).contains("開発者モード"));
    assert!(!message_for("not_registered", true).contains("開発者モード"));
    assert!(message_for("disabled", true).contains("詳細オプション"));
    assert!(message_for("enabled", true).contains("KagiHub"));
    assert!(message_for("missing", true).contains("入っていません"));
}

fn read_text(relative: &str) -> String {
    std::fs::read_to_string(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)).expect(relative)
}

fn attribute<'a>(xml: &'a str, element: &str, name: &str) -> &'a str {
    let start = xml.find(&format!("<{element} ")).unwrap_or_else(|| panic!("<{element}> missing"));
    let tail = &xml[start..];
    let tail = &tail[tail.find(&format!(" {name}=\"")).unwrap_or_else(|| panic!("{element} {name} missing")) + name.len() + 3..];
    &tail[..tail.find('"').unwrap()]
}

#[test]
fn the_setup_puts_the_provider_and_its_package_where_the_package_expects_them() {
    let config: serde_json::Value = serde_json::from_str(&read_text("tauri.conf.json")).expect("tauri.conf.json");
    let resources = &config["bundle"]["resources"];
    assert_eq!(resources["passkey-provider/target/release/key-vault-passkey-provider.exe"], PROVIDER_EXE);
    assert_eq!(resources["passkey-package/AppxManifest.xml"], "passkey-package/AppxManifest.xml");
    assert_eq!(resources["passkey-package/logo.png"], "passkey-package/logo.png");
    assert!(config["build"]["beforeBuildCommand"].as_str().unwrap().contains("node scripts/desktop/build-passkey-provider.mjs"));

    let package = read_text("passkey-package/AppxManifest.xml");
    let exe_manifest = read_text("passkey-package/passkey-provider.exe.manifest");
    assert_eq!(attribute(&package, "Identity", "Name"), PACKAGE_NAME);
    assert_eq!(attribute(&exe_manifest, "msix", "packageName"), PACKAGE_NAME);
    assert_eq!(attribute(&package, "Identity", "Publisher"), attribute(&exe_manifest, "msix", "publisher"));
    assert_eq!(attribute(&package, "Application", "Id"), attribute(&exe_manifest, "msix", "applicationId"));
    assert_eq!(attribute(&package, "Application", "Executable"), PROVIDER_EXE);
    assert_eq!(attribute(&package, "com:ExeServer", "Executable"), PROVIDER_EXE);
    let clsid = crate::passkey_plugin_ctap::PLUGIN_CLSID;
    let expected = format!(
        "{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{}",
        clsid.data1, clsid.data2, clsid.data3, clsid.data4[0], clsid.data4[1],
        clsid.data4[2..].iter().map(|byte| format!("{byte:02X}")).collect::<String>()
    );
    assert_eq!(attribute(&package, "com:Class", "Id"), expected);
}

#[test]
fn status_without_the_provider_next_to_the_test_runner_is_missing() {
    // The test runner lives in target\...\deps, where no provider exe is copied.
    assert_eq!(provider_exe(), Err("PASSKEY_PROVIDER_MISSING".to_string()));
    let status = status_now();
    assert_eq!(status.state, "missing");
    assert_eq!(status.developer_mode, developer_mode_on());
}

#[test]
fn the_package_is_registered_from_a_copy_the_user_can_write_next_to() {
    // Windows writes microsoft.system.package.metadata next to the manifest it registers. The
    // install folder is under Program Files, which a normal user cannot write (0x80070005,
    // measured on the user's PC 2026-12-04), so the manifest is copied to LocalAppData first.
    let scratch = std::env::temp_dir().join(format!("kv-passkey-stage-{}", std::process::id()));
    let root = scratch.join("install");
    let local = scratch.join("local");
    std::fs::create_dir_all(root.join("passkey-package")).unwrap();
    std::fs::write(root.join("passkey-package").join("AppxManifest.xml"), "<Package/>").unwrap();

    let staged = stage_package_manifest(&root, &local).expect("stage");

    assert_eq!(staged, local.join("Key-Vault").join("passkey-package").join("AppxManifest.xml"));
    assert!(!staged.starts_with(&root), "the registered manifest must not sit in the install folder");
    assert_eq!(std::fs::read_to_string(&staged).unwrap(), "<Package/>");
    // A second run (turning it off and on again) replaces the copy.
    std::fs::write(root.join("passkey-package").join("AppxManifest.xml"), "<Package v=\"2\"/>").unwrap();
    assert_eq!(std::fs::read_to_string(stage_package_manifest(&root, &local).unwrap()).unwrap(), "<Package v=\"2\"/>");
    std::fs::remove_dir_all(&scratch).unwrap();
}

#[test]
fn staging_without_the_setup_manifest_says_the_provider_is_missing() {
    let scratch = std::env::temp_dir().join(format!("kv-passkey-stage-missing-{}", std::process::id()));
    assert_eq!(stage_package_manifest(&scratch.join("install"), &scratch.join("local")), Err("PASSKEY_PROVIDER_MISSING".to_string()));
}

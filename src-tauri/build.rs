fn main() {
    // The Tauri CLI sets this for the app alone. The helper programs are built by plain cargo
    // (scripts/desktop/build-atomic-replace.mjs) and would need the Visual C++ runtime, which a
    // clean Windows lacks.
    if std::env::var("PROFILE").as_deref() == Ok("release") {
        std::env::set_var("STATIC_VCRUNTIME", "true");
    }
    // Task Manager and the file properties show the product name written into the exe. The setting
    // itself stays Key-Vault, because the install folder and the upgrade path come from it.
    let mut config: serde_json::Value = std::env::var("TAURI_CONFIG")
        .ok()
        .map(|text| serde_json::from_str(&text).expect("TAURI_CONFIG is not JSON"))
        .unwrap_or_else(|| serde_json::json!({}));
    config["productName"] = "KagiHub".into();
    std::env::set_var("TAURI_CONFIG", config.to_string());
    tauri_build::build()
}

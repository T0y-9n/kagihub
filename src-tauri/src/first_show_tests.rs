/// The main window must be created hidden. A window is visible from its creation by default, and
/// `--hidden` could only hide it afterwards: on 2026-12-29 the autostart showed a blank white window,
/// and the same start measured 236 to 512 ms of a visible window before the page was loaded.
#[test]
fn the_main_window_is_created_hidden_in_every_edition() {
    let internal: serde_json::Value =
        serde_json::from_str(include_str!("../tauri.conf.json")).expect("tauri.conf.json");
    let windows = internal["app"]["windows"].as_array().expect("app.windows");
    assert!(!windows.is_empty());
    for window in windows {
        assert_eq!(window["visible"], serde_json::Value::Bool(false), "created visible: {}", window["title"]);
    }
    // The public settings are laid over the internal ones, and an array there replaces this list.
    let public: serde_json::Value =
        serde_json::from_str(include_str!("../tauri.public.conf.json")).expect("tauri.public.conf.json");
    assert!(public["app"]["windows"].is_null(), "the public edition must keep the same window");
}

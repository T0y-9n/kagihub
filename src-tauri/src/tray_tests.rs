/// The tray menu item shows the autostart state. After a click toggles it,
/// the item must be rewritten from the new state; otherwise the menu keeps
/// saying "off" although the Run entry was written to HKCU.
#[test]
fn autostart_menu_item_is_rewritten_after_the_toggle() {
    let source = include_str!("lib.rs");
    let arm = source
        .find("\"autostart\" =>")
        .expect("the tray must handle the autostart menu id");
    let rest = &source[arm..];
    let end = rest.find("\"quit\" =>").expect("quit arm follows autostart");
    let arm = &rest[..end];
    let toggle = arm
        .find("toggle_autostart(app)")
        .expect("the autostart arm must toggle");
    let relabel = arm
        .find(".set_text(autostart_label(app))")
        .expect("the autostart arm must rewrite the menu text from the new state");
    assert!(toggle < relabel, "the text must be read after the toggle");
}

#[cfg(windows)]
fn main() {
    std::process::exit(key_vault_desktop_lib::adapter_connector::main());
}

#[cfg(not(windows))]
fn main() {
    std::process::exit(1);
}

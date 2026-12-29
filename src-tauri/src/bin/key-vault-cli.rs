#[cfg(windows)]
fn main() {
    std::process::exit(key_vault_desktop_lib::broker_cli_launcher::main());
}

#[cfg(not(windows))]
fn main() {
    std::process::exit(1);
}

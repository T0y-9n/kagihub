// Embeds passkey-package/passkey-provider.exe.manifest: Windows gives the exe the identity of the
// registered package only when its manifest names that package (<msix>).
fn main() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    // A clean Windows lacks the Visual C++ runtime, so the exe carries it.
    static_vcruntime::metabuild();
    let manifest = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap())
        .join("..")
        .join("passkey-package")
        .join("passkey-provider.exe.manifest");
    println!("cargo:rerun-if-changed={}", manifest.display());
    println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
    println!("cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}", manifest.display());
}

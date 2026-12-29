#![cfg(windows)]

use std::{fs, path::PathBuf, process::Command};

use rcgen::{BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, KeyPair};
use sha2::{Digest, Sha256};

fn certificate(is_ca: IsCa, usages: Vec<ExtendedKeyUsagePurpose>) -> (PathBuf, String) {
    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "KagiHub QA Company");
    params.is_ca = is_ca;
    params.extended_key_usages = usages;
    let cert = params.self_signed(&KeyPair::generate().unwrap()).unwrap();
    let path = std::env::temp_dir().join(format!("kv-company-{:016x}.cer", rand::random::<u64>()));
    fs::write(&path, cert.der()).unwrap();
    (path, format!("{:X}", Sha256::digest(cert.der())))
}

fn trust_command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_kv-trust-company"))
}

#[test]
fn shows_the_company_and_sha256_of_a_real_certificate() {
    let (path, fingerprint) = certificate(
        IsCa::ExplicitNoCa,
        vec![ExtendedKeyUsagePurpose::CodeSigning],
    );
    let output = trust_command().arg("inspect").arg(&path).output().unwrap();
    fs::remove_file(path).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("KagiHub QA Company"));
    assert!(stdout.contains(&fingerprint));
}

#[test]
fn rejects_certificates_with_a_ca_flag_or_another_usage() {
    for (is_ca, usages) in [
        (
            IsCa::Ca(BasicConstraints::Unconstrained),
            vec![ExtendedKeyUsagePurpose::CodeSigning],
        ),
        (
            IsCa::ExplicitNoCa,
            vec![
                ExtendedKeyUsagePurpose::CodeSigning,
                ExtendedKeyUsagePurpose::ServerAuth,
            ],
        ),
    ] {
        let (path, _) = certificate(is_ca, usages);
        let output = trust_command().arg("inspect").arg(&path).output().unwrap();
        fs::remove_file(path).unwrap();
        assert!(!output.status.success());
    }
}

#[test]
fn an_unconfirmed_fingerprint_cannot_change_trust() {
    let (path, _) = certificate(
        IsCa::ExplicitNoCa,
        vec![ExtendedKeyUsagePurpose::CodeSigning],
    );
    for action in ["install", "remove"] {
        let output = trust_command()
            .arg(action)
            .arg(&path)
            .arg("001122")
            .output()
            .unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("確認した指紋を指定"));
    }
    fs::remove_file(path).unwrap();
}

//! Development certificate generation for the TLS/WS carrier.
//!
//! Production deployments should use ACME/Let's Encrypt (M2+). For local
//! development and tests, this creates a small private CA and a server
//! certificate signed by it. Clients trust `ca.pem` via `--tls-ca`.

use std::fs;
use std::io;
use std::path::Path;

use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};

/// PEM-encoded development PKI material.
#[derive(Clone, Debug)]
pub struct DevCerts {
    pub ca_pem: String,
    pub cert_pem: String,
    pub key_pem: String,
}

/// Generate a private CA and a leaf server certificate for `domains`.
pub fn generate_dev_certs(domains: &[String]) -> Result<DevCerts, rcgen::Error> {
    let domains: Vec<String> = if domains.is_empty() {
        vec!["localhost".to_string(), "decoy.allotrope.test".to_string()]
    } else {
        domains.to_vec()
    };

    // CA
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "Allotrope Decoy Dev CA");
    ca_params.distinguished_name = ca_dn;
    ca_params.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let ca_key = KeyPair::generate()?;
    let ca_cert = ca_params.self_signed(&ca_key)?;

    // Leaf signed by CA
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let mut leaf_params = CertificateParams::new(domains.clone())?;
    let mut leaf_dn = DistinguishedName::new();
    leaf_dn.push(DnType::CommonName, domains[0].clone());
    leaf_params.distinguished_name = leaf_dn;
    leaf_params.is_ca = IsCa::NoCa;
    leaf_params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let leaf_key = KeyPair::generate()?;
    let leaf_cert = leaf_params.signed_by(&leaf_key, &issuer)?;

    Ok(DevCerts {
        ca_pem: ca_cert.pem(),
        cert_pem: leaf_cert.pem(),
        key_pem: leaf_key.serialize_pem(),
    })
}

/// Write `ca.pem`, `cert.pem`, `key.pem` into `dir` (`key.pem` gets 0600 on Unix).
pub fn write_dev_certs(dir: &Path, domains: &[String]) -> io::Result<()> {
    let certs = generate_dev_certs(domains)
        .map_err(|e| io::Error::other(format!("certificate generation failed: {e}")))?;
    fs::create_dir_all(dir)?;
    fs::write(dir.join("ca.pem"), certs.ca_pem)?;
    fs::write(dir.join("cert.pem"), certs.cert_pem)?;
    fs::write(dir.join("key.pem"), certs.key_pem)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(dir.join("key.pem"), fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_pem_chain() {
        let certs = generate_dev_certs(&["localhost".into(), "decoy.example".into()]).unwrap();
        assert!(certs.ca_pem.contains("BEGIN CERTIFICATE"));
        assert!(certs.cert_pem.contains("BEGIN CERTIFICATE"));
        assert!(certs.key_pem.contains("BEGIN PRIVATE KEY"));
        assert_ne!(certs.ca_pem, certs.cert_pem);
    }
}

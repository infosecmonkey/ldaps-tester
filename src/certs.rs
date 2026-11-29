//! Loading trust certificates from PEM, DER (.cer/.crt/.der) and PKCS#12 (.p12/.pfx)
//! files, and printing a readable summary of a certificate.

use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use clap::ValueEnum;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, serde::Serialize, serde::Deserialize)]
pub enum CertFormat {
    /// Base64 text with -----BEGIN CERTIFICATE----- blocks (may hold a whole chain)
    Pem,
    /// Binary DER (what Windows usually exports as .cer)
    Der,
    /// PKCS#12 bundle (.p12 / .pfx); only the certificates in it are used
    Pkcs12,
}

/// Work out the format from the extension and, when that is ambiguous, the content.
/// `.cer` and `.crt` files are PEM or DER depending on who exported them.
fn detect(path: &Path, data: &[u8]) -> CertFormat {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "p12" || ext == "pfx" {
        return CertFormat::Pkcs12;
    }
    if data.windows(10).any(|w| w == b"-----BEGIN") {
        return CertFormat::Pem;
    }
    if X509Certificate::from_der(data).is_ok() {
        return CertFormat::Der;
    }
    CertFormat::Pkcs12
}

pub fn load(
    path: &Path,
    forced: Option<CertFormat>,
    p12_password: Option<&str>,
    prompt: &dyn Fn(&Path) -> Option<String>,
) -> Result<(CertFormat, Vec<CertificateDer<'static>>)> {
    let data = std::fs::read(path).with_context(|| format!("cannot read {}", path.display()))?;
    let format = forced.unwrap_or_else(|| detect(path, &data));
    let certs = match format {
        CertFormat::Pem => {
            let certs: Vec<_> = CertificateDer::pem_slice_iter(&data)
                .collect::<Result<_, _>>()
                .map_err(|e| anyhow!("invalid PEM in {}: {e:?}", path.display()))?;
            if certs.is_empty() {
                bail!("no CERTIFICATE blocks found in {}", path.display());
            }
            certs
        }
        CertFormat::Der => {
            X509Certificate::from_der(&data)
                .map_err(|e| anyhow!("{} is not a DER certificate: {e}", path.display()))?;
            vec![CertificateDer::from(data)]
        }
        CertFormat::Pkcs12 => load_pkcs12(path, &data, p12_password, prompt)?,
    };
    Ok((format, certs))
}

fn load_pkcs12(
    path: &Path,
    data: &[u8],
    password: Option<&str>,
    prompt: &dyn Fn(&Path) -> Option<String>,
) -> Result<Vec<CertificateDer<'static>>> {
    let parse = |pw: &str| {
        p12_keystore::Pkcs12Archive::from_pkcs12(data, pw).map_err(|e| {
            let msg = e.to_string();
            if msg.to_ascii_lowercase().contains("mac") {
                anyhow!("{msg} (wrong password?)")
            } else {
                anyhow!(msg)
            }
        })
    };

    let archive = match password {
        Some(pw) => parse(pw).with_context(|| format!("cannot open PKCS#12 {}", path.display()))?,
        // No password given: many CA exports use an empty one, so try that before asking.
        None => match parse("") {
            Ok(a) => a,
            Err(_) => {
                let Some(pw) = prompt(path) else {
                    bail!(
                        "PKCS#12 file {} is password protected; enter its password",
                        path.display()
                    );
                };
                parse(&pw)
                    .with_context(|| format!("cannot open PKCS#12 {}", path.display()))?
            }
        },
    };

    let certs: Vec<_> = archive
        .certs
        .iter()
        .map(|bag| CertificateDer::from(bag.cert.as_der().to_vec()))
        .collect();
    if certs.is_empty() {
        bail!("PKCS#12 file {} holds no certificates", path.display());
    }
    Ok(certs)
}

pub fn sha256_fingerprint(der: &[u8]) -> String {
    Sha256::digest(der)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Names the certificate is valid for (DNS and IP SANs), for hints and display.
pub fn subject_alt_names(cert: &X509Certificate) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::DNSName(d) => out.push(format!("DNS:{d}")),
                GeneralName::IPAddress(ip) => match ip.len() {
                    4 => out.push(format!("IP:{}", std::net::Ipv4Addr::from(<[u8; 4]>::try_from(*ip).unwrap()))),
                    16 => out.push(format!("IP:{}", std::net::Ipv6Addr::from(<[u8; 16]>::try_from(*ip).unwrap()))),
                    _ => {}
                },
                _ => {}
            }
        }
    }
    out
}

/// A multi-line summary of one certificate.
pub fn describe(der: &[u8]) -> Vec<String> {
    let mut lines = Vec::new();
    match X509Certificate::from_der(der) {
        Ok((_, cert)) => {
            let validity = cert.validity();
            let status = if validity.not_after.timestamp() < now() {
                "EXPIRED"
            } else if validity.not_before.timestamp() > now() {
                "NOT YET VALID"
            } else {
                "valid now"
            };
            let is_ca = cert
                .basic_constraints()
                .ok()
                .flatten()
                .map(|bc| bc.value.ca)
                .unwrap_or(false);
            let self_signed = cert.subject() == cert.issuer();
            lines.push(format!("Subject : {}", cert.subject()));
            lines.push(format!("Issuer  : {}", cert.issuer()));
            lines.push(format!(
                "Valid   : {} -> {} ({status})",
                validity.not_before, validity.not_after
            ));
            let sans = subject_alt_names(&cert);
            if !sans.is_empty() {
                lines.push(format!("SANs    : {}", sans.join(", ")));
            }
            lines.push(format!(
                "Type    : {}{}",
                if is_ca { "CA certificate" } else { "end-entity certificate" },
                if self_signed { ", self-signed" } else { "" }
            ));
            lines.push(format!("SHA-256 : {}", sha256_fingerprint(der)));
        }
        Err(e) => lines.push(format!("(could not parse certificate: {e})")),
    }
    lines
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

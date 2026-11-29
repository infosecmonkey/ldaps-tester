//! The test itself, shared by the CLI and the GUI. Progress goes to a [`Sink`] as
//! leveled lines, so each front end can render it its own way.

use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use clap::ValueEnum;
use ldap3::exop::{WhoAmI, WhoAmIResp};
use ldap3::{LdapConnAsync, LdapConnSettings, Scope, SearchEntry, SearchOptions, StdStream};
use rustls::pki_types::CertificateDer;
use rustls::{CertificateError, ClientConfig, Error as TlsError, RootCertStore};
use serde::{Deserialize, Serialize};

use crate::certs::{self, CertFormat};
use crate::verify::{Observed, Outcome, RecordingVerifier};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    /// A numbered step heading.
    Step,
    Ok,
    Warn,
    Info,
    /// Certificate detail lines, indented under an Info line.
    Detail,
    Fail,
}

pub trait Sink {
    fn emit(&mut self, level: Level, text: String);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize, Default)]
pub enum SearchScope {
    Base,
    One,
    #[default]
    Sub,
}

#[derive(Debug, Clone)]
pub struct SearchParams {
    pub base: String,
    pub filter: String,
    pub scope: SearchScope,
    pub attrs: Vec<String>,
    pub limit: i32,
}

#[derive(Debug, Clone)]
pub struct TestOptions {
    pub host: String,
    pub port: Option<u16>,
    pub starttls: bool,
    pub certs: Vec<PathBuf>,
    pub cert_format: Option<CertFormat>,
    pub p12_password: Option<String>,
    pub system_roots: bool,
    pub tls_name: Option<String>,
    pub insecure: bool,
    /// `None` means an anonymous bind.
    pub bind_dn: Option<String>,
    pub password: String,
    pub allow_empty_password: bool,
    pub whoami: bool,
    pub search: Option<SearchParams>,
    pub timeout_secs: u64,
}

struct Out<'a> {
    sink: &'a mut dyn Sink,
    step: u8,
}

impl Out<'_> {
    fn step(&mut self, title: &str) {
        self.step += 1;
        self.sink.emit(Level::Step, format!("[{}] {title}", self.step));
    }
    fn ok(&mut self, t: impl Into<String>) {
        self.sink.emit(Level::Ok, t.into());
    }
    fn warn(&mut self, t: impl Into<String>) {
        self.sink.emit(Level::Warn, t.into());
    }
    fn info(&mut self, t: impl Into<String>) {
        self.sink.emit(Level::Info, t.into());
    }
    fn cert(&mut self, der: &[u8]) {
        for line in certs::describe(der) {
            self.sink.emit(Level::Detail, line);
        }
    }
}

/// Run the whole test. `p12_prompt` is asked for a PKCS#12 password when none was
/// given and the empty password doesn't open the file; return `None` to give up.
pub async fn run(
    opts: &TestOptions,
    sink: &mut dyn Sink,
    p12_prompt: &dyn Fn(&Path) -> Option<String>,
) -> Result<()> {
    let mut out = Out { sink, step: 0 };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let host = opts.host.trim();
    if host.is_empty() {
        bail!("no server host given");
    }
    let port = opts.port.unwrap_or(if opts.starttls { 389 } else { 636 });
    let timeout = Duration::from_secs(opts.timeout_secs.max(1));
    let mode = if opts.starttls { "LDAP + StartTLS" } else { "LDAPS" };
    out.info(format!("Target: {host}:{port} ({mode})"));

    let bind = match &opts.bind_dn {
        Some(dn) if !dn.trim().is_empty() => {
            if opts.password.is_empty() && !opts.allow_empty_password {
                bail!(
                    "empty password: the server would accept this as an unauthenticated bind \
                     without checking credentials (allow empty password to send it anyway)"
                );
            }
            Some((dn.trim().to_string(), opts.password.clone()))
        }
        _ => None,
    };

    // ---------------------------------------------------------------- trust
    out.step("Loading trust anchors");
    let mut roots = RootCertStore::empty();
    let mut pinned = Vec::new();
    for path in &opts.certs {
        let (format, list) =
            certs::load(path, opts.cert_format, opts.p12_password.as_deref(), p12_prompt)?;
        out.ok(format!(
            "{} ({format:?}, {} certificate{})",
            path.display(),
            list.len(),
            if list.len() == 1 { "" } else { "s" }
        ));
        for (i, c) in list.iter().enumerate() {
            out.info(format!("#{}", i + 1));
            out.cert(c);
        }
        let (_, ignored) = roots.add_parsable_certificates(list.iter().cloned());
        if ignored > 0 {
            out.warn(format!(
                "{ignored} certificate(s) could not be used as trust anchors (kept for pinning)"
            ));
        }
        pinned.extend(list);
    }
    if opts.system_roots || opts.certs.is_empty() {
        let res = rustls_native_certs::load_native_certs();
        let (added, _) = roots.add_parsable_certificates(res.certs);
        out.ok(format!("macOS system trust store: {added} root certificates"));
        for e in res.errors {
            out.warn(format!("system store: {e}"));
        }
    }
    if opts.insecure {
        out.warn("skip verification is on: the server certificate will be accepted even if untrusted");
    }

    // ------------------------------------------------------------------ tcp
    out.step("TCP connection");
    let stream = tcp_connect(&mut out, host, port, timeout)?;

    // ------------------------------------------------------------------ tls
    out.step(if opts.starttls {
        "StartTLS negotiation and certificate check"
    } else {
        "TLS handshake and certificate check"
    });
    let tls_name = opts
        .tls_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(host)
        .to_string();
    if tls_name != host {
        out.info(format!("verifying certificate against name: {tls_name}"));
    }
    let verifier = Arc::new(RecordingVerifier::new(
        roots,
        pinned,
        opts.insecure,
        provider.clone(),
    ));
    let observed = verifier.observed.clone();
    let config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();

    let settings = LdapConnSettings::new()
        .set_conn_timeout(timeout)
        .set_config(Arc::new(config))
        .set_starttls(opts.starttls)
        .set_std_stream(StdStream::Tcp(stream));
    // The URL host only drives SNI and the certificate name check here; the TCP
    // stream is already connected to the real address.
    let url = format!(
        "{}://{}:{port}",
        if opts.starttls { "ldap" } else { "ldaps" },
        url_host(&tls_name)
    );

    let started = Instant::now();
    let conn = LdapConnAsync::with_settings(settings, &url).await;
    let seen = observed.lock().unwrap().clone();
    if let Some(seen) = &seen {
        report_chain(&mut out, seen);
    }
    let (conn, mut ldap) = match conn {
        Ok(pair) => pair,
        Err(e) => {
            if let Some(Observed {
                outcome: Outcome::Failed { error },
                chain,
                ..
            }) = &seen
            {
                explain_tls_failure(&mut out, error, chain, &tls_name);
                bail!("certificate verification failed: {error}");
            }
            if seen.is_none() {
                out.warn("the server never presented a certificate");
                if opts.starttls {
                    out.info("check that the server supports StartTLS on this port");
                } else {
                    out.info("check that this port speaks LDAPS (TLS), not plain LDAP (try StartTLS on 389)");
                    out.info("on Active Directory, LDAPS only works once the DC has a server certificate");
                }
            }
            return Err(anyhow!(e).context("TLS/LDAP connection failed"));
        }
    };
    ldap3::drive!(conn);
    out.ok(format!(
        "secure connection established in {} ms",
        started.elapsed().as_millis()
    ));

    // ----------------------------------------------------------------- bind
    out.step("Bind");
    let (dn, pw) = match &bind {
        Some((dn, pw)) => {
            out.info(format!("simple bind as {dn}"));
            (dn.as_str(), pw.as_str())
        }
        None => {
            out.info("anonymous bind (no bind DN)");
            ("", "")
        }
    };
    let started = Instant::now();
    let res = ldap
        .with_timeout(timeout)
        .simple_bind(dn, pw)
        .await
        .context("bind request failed")?;
    if res.rc != 0 {
        bail!("bind rejected: {}", describe_ldap_result(&res));
    }
    out.ok(format!("bind successful in {} ms", started.elapsed().as_millis()));

    // --------------------------------------------------------------- extras
    if opts.whoami {
        out.step("WhoAmI");
        match ldap
            .with_timeout(timeout)
            .extended(WhoAmI)
            .await
            .and_then(|r| r.success())
        {
            Ok((exop, _)) => {
                let resp: WhoAmIResp = exop.parse();
                let id = if resp.authzid.is_empty() {
                    "(anonymous)".into()
                } else {
                    resp.authzid
                };
                out.ok(format!("authorization identity: {id}"));
            }
            Err(e) => out.warn(format!("WhoAmI failed: {e}")),
        }
    }

    if let Some(s) = &opts.search {
        out.step("Test search");
        let filter = if s.filter.trim().is_empty() { "(objectClass=*)" } else { s.filter.trim() };
        out.info(format!("base: {}  filter: {filter}  scope: {:?}", s.base, s.scope));
        let scope = match s.scope {
            SearchScope::Base => Scope::Base,
            SearchScope::One => Scope::OneLevel,
            SearchScope::Sub => Scope::Subtree,
        };
        let attrs: Vec<&str> = if s.attrs.is_empty() {
            vec!["*"]
        } else {
            s.attrs.iter().map(String::as_str).collect()
        };
        let res = ldap
            .with_timeout(timeout)
            .with_search_options(SearchOptions::new().sizelimit(s.limit))
            .search(&s.base, scope, filter, attrs)
            .await
            .context("search request failed")?;
        let (entries, result) = (res.0, res.1);
        // rc 4 = sizeLimitExceeded, which is expected with a limit.
        if result.rc != 0 && result.rc != 4 {
            bail!("search failed: {}", describe_ldap_result(&result));
        }
        out.ok(format!(
            "{} entr{} returned{}",
            entries.len(),
            if entries.len() == 1 { "y" } else { "ies" },
            if result.rc == 4 { " (size limit reached)" } else { "" }
        ));
        for e in entries {
            let e = SearchEntry::construct(e);
            out.info(format!("dn: {}", e.dn));
            let mut keys: Vec<_> = e.attrs.keys().collect();
            keys.sort();
            for k in keys {
                for v in &e.attrs[k] {
                    out.sink.emit(Level::Detail, format!("{k}: {v}"));
                }
            }
            for (k, vals) in &e.bin_attrs {
                out.sink.emit(Level::Detail, format!("{k}: <{} binary value(s)>", vals.len()));
            }
        }
    }

    let _ = ldap.unbind().await;
    Ok(())
}

fn tcp_connect(out: &mut Out, host: &str, port: u16, timeout: Duration) -> Result<TcpStream> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .with_context(|| format!("cannot resolve {host}"))?
        .collect();
    if host.parse::<IpAddr>().is_err() {
        let list: Vec<String> = addrs.iter().map(|a| a.ip().to_string()).collect();
        out.ok(format!("{host} resolves to {}", list.join(", ")));
    }
    let mut last_err = None;
    for addr in &addrs {
        let started = Instant::now();
        match TcpStream::connect_timeout(addr, timeout) {
            Ok(s) => {
                out.ok(format!(
                    "connected to {addr} in {} ms",
                    started.elapsed().as_millis()
                ));
                return Ok(s);
            }
            Err(e) => {
                out.warn(format!("{addr}: {e}"));
                last_err = Some(e);
            }
        }
    }
    Err(anyhow!(
        "could not open a TCP connection to {host}:{port} ({}); check the address, port and firewalls",
        last_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "no addresses".into())
    ))
}

fn url_host(name: &str) -> String {
    match name.parse::<IpAddr>() {
        Ok(IpAddr::V6(v6)) => format!("[{v6}]"),
        _ => name.to_string(),
    }
}

fn report_chain(out: &mut Out, seen: &Observed) {
    out.info(format!("server presented {} certificate(s):", seen.chain.len()));
    for (i, c) in seen.chain.iter().enumerate() {
        out.info(format!(
            "#{} {}",
            i + 1,
            if i == 0 { "(server)" } else { "(intermediate/CA)" }
        ));
        out.cert(c);
    }
    match &seen.outcome {
        Outcome::Verified => out.ok(format!(
            "certificate chain trusted and valid for \"{}\"",
            seen.server_name
        )),
        Outcome::Pinned { webpki_error } => {
            out.ok("server certificate exactly matches a loaded certificate (pinned)");
            out.warn(format!("full chain validation would have failed: {webpki_error}"));
        }
        Outcome::Insecure { would_fail } => {
            out.warn("certificate accepted only because verification is skipped");
            if let Some(e) = would_fail {
                out.warn(format!("normal validation would fail: {e}"));
            }
        }
        Outcome::Failed { .. } => {}
    }
}

fn explain_tls_failure(out: &mut Out, err: &TlsError, chain: &[CertificateDer<'static>], name: &str) {
    let TlsError::InvalidCertificate(ce) = err else {
        return;
    };
    match ce {
        CertificateError::UnknownIssuer => {
            out.info("hint: the server's chain does not lead to any certificate you loaded.");
            out.info("      load the issuing (root) CA certificate, or the server's exact certificate to pin it.");
            if let Some(Ok((_, c))) = chain.last().map(|c| x509_parser::parse_x509_certificate(c)) {
                out.info(format!(
                    "      the top of the presented chain was issued by: {}",
                    c.issuer()
                ));
            }
        }
        CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
            out.info(format!("hint: the certificate is not issued for \"{name}\"."));
            if let Some(Ok((_, c))) = chain.first().map(|c| x509_parser::parse_x509_certificate(c)) {
                let sans = certs::subject_alt_names(&c);
                if !sans.is_empty() {
                    out.info(format!("      it is valid for: {}", sans.join(", ")));
                }
            }
            out.info("      connect with one of those names, or keep the IP and set the TLS name to it.");
        }
        CertificateError::Expired | CertificateError::ExpiredContext { .. } => {
            out.info("hint: the server certificate (or one in its chain) has expired.");
        }
        CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
            out.info("hint: the certificate is not valid yet; check the clocks on this Mac and the server.");
        }
        _ => {}
    }
}

fn describe_ldap_result(r: &ldap3::LdapResult) -> String {
    let name = match r.rc {
        1 => "operationsError",
        2 => "protocolError",
        7 => "authMethodNotSupported",
        8 => "strongerAuthRequired",
        13 => "confidentialityRequired",
        32 => "noSuchObject",
        34 => "invalidDNSyntax",
        48 => "inappropriateAuthentication",
        49 => "invalidCredentials",
        50 => "insufficientAccessRights",
        51 => "busy",
        52 => "unavailable",
        53 => "unwillingToPerform",
        _ => "",
    };
    let mut s = format!("rc={} {name}", r.rc);
    let text = r.text.trim_end_matches('\0').trim();
    if !text.is_empty() {
        s.push_str(&format!(" \"{text}\""));
        // Active Directory puts the real reason in the "data XXX" part of the message.
        if let Some(code) = text
            .split("data ")
            .nth(1)
            .map(|t| t.split(',').next().unwrap_or("").trim())
        {
            let reason = match code {
                "525" => Some("user not found"),
                "52e" => Some("wrong password"),
                "530" => Some("logon not permitted at this time"),
                "531" => Some("logon not permitted from this workstation"),
                "532" => Some("password expired"),
                "533" => Some("account disabled"),
                "701" => Some("account expired"),
                "773" => Some("user must reset password"),
                "775" => Some("account locked out"),
                _ => None,
            };
            if let Some(reason) = reason {
                s.push_str(&format!(" -> Active Directory: {reason}"));
            }
        }
    }
    s
}

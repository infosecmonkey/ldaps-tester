//! Command-line front end.

use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::Parser;

use crate::certs::CertFormat;
use crate::core::{self, Level, SearchParams, SearchScope, Sink, TestOptions};

/// Test an LDAPS (or LDAP + StartTLS) server: TCP reachability, TLS trust against
/// a certificate you supply, and a simple bind. Run with no arguments (or `gui`)
/// to open the graphical interface.
#[derive(Parser, Debug)]
#[command(version, about, after_help = EXAMPLES)]
pub struct Cli {
    /// Server hostname or IP address
    #[arg(short = 'H', long)]
    pub host: String,

    /// Port [default: 636 for LDAPS, 389 with --starttls]
    #[arg(short, long)]
    pub port: Option<u16>,

    /// Connect in plain LDAP and upgrade with StartTLS instead of LDAPS
    #[arg(long)]
    pub starttls: bool,

    /// Certificate to trust: the issuing CA, or the server's own cert. PEM, DER/.cer or
    /// PKCS#12 (.p12/.pfx). Repeat for several files.
    #[arg(short, long = "cert", value_name = "FILE")]
    pub certs: Vec<PathBuf>,

    /// Force the certificate file format instead of detecting it
    #[arg(long, value_enum)]
    pub cert_format: Option<CertFormat>,

    /// Password for PKCS#12 files (prompted for if needed and not given)
    #[arg(long, env = "LDAPS_P12_PASSWORD", hide_env_values = true)]
    pub p12_password: Option<String>,

    /// Also trust the macOS system/keychain roots (the default when no --cert is given)
    #[arg(long)]
    pub system_roots: bool,

    /// Name to check the server certificate against and send as SNI. Use this when
    /// you connect by IP but the certificate is issued to a hostname.
    #[arg(long, value_name = "NAME")]
    pub tls_name: Option<String>,

    /// Skip certificate verification (still shows what would have failed)
    #[arg(short = 'k', long)]
    pub insecure: bool,

    /// Bind DN or UPN, e.g. "CN=svc,OU=Users,DC=corp,DC=local" or "svc@corp.local".
    /// Omit for an anonymous bind.
    #[arg(short = 'D', long)]
    pub bind_dn: Option<String>,

    /// Bind password (prompted for if a bind DN is given without one)
    #[arg(short = 'w', long, env = "LDAP_BIND_PASSWORD", hide_env_values = true)]
    pub password: Option<String>,

    /// Allow a bind DN with an empty password. Servers treat that as an
    /// "unauthenticated bind" and report success without checking anything.
    #[arg(long)]
    pub allow_empty_password: bool,

    /// Run the WhoAmI extended operation after binding
    #[arg(long)]
    pub whoami: bool,

    /// Search base: run a test search after binding
    #[arg(short = 'b', long)]
    pub base: Option<String>,

    /// Search filter
    #[arg(short = 'f', long, default_value = "(objectClass=*)")]
    pub filter: String,

    /// Search scope
    #[arg(long, value_enum, default_value_t = SearchScope::Sub)]
    pub scope: SearchScope,

    /// Attributes to return (comma separated); default all user attributes
    #[arg(short = 'a', long, value_delimiter = ',')]
    pub attrs: Vec<String>,

    /// Maximum entries to return from the test search
    #[arg(long, default_value_t = 5)]
    pub limit: i32,

    /// Timeout in seconds for connect and each operation
    #[arg(short, long, default_value_t = 10)]
    pub timeout: u64,
}

const EXAMPLES: &str = "\
Examples:
  # Open the GUI
  ldaps-tester

  # LDAPS to a DC, trusting the enterprise root CA, bind with a UPN
  ldaps-tester -H dc01.corp.local -c corp-root-ca.cer -D svc_ldap@corp.local

  # Connect by IP, but verify the cert against the DC's hostname
  ldaps-tester -H 10.0.0.10 --tls-name dc01.corp.local -c ca.pem -D svc_ldap@corp.local

  # CA from a PKCS#12 bundle, StartTLS on 389, then WhoAmI and a search
  ldaps-tester -H ldap.example.com --starttls -c bundle.p12 \\
      -D 'cn=admin,dc=example,dc=com' --whoami -b 'dc=example,dc=com' -f '(uid=jdoe)'

  # Just look at what certificate the server presents
  ldaps-tester -H 10.0.0.10 -k";

struct Stdout;

impl Sink for Stdout {
    fn emit(&mut self, level: Level, text: String) {
        match level {
            Level::Step => println!("\n{text}"),
            Level::Ok => println!("    \u{2714} {text}"),
            Level::Warn => println!("    ! {text}"),
            Level::Info => println!("      {text}"),
            Level::Detail => println!("        {text}"),
            Level::Fail => println!("    \u{2718} {text}"),
        }
    }
}

impl Cli {
    fn into_options(self) -> Result<TestOptions> {
        let password = match (&self.bind_dn, self.password) {
            (Some(dn), None) => rpassword::prompt_password(format!("Password for {dn}: "))?,
            (_, pw) => pw.unwrap_or_default(),
        };
        Ok(TestOptions {
            host: self.host,
            port: self.port,
            starttls: self.starttls,
            certs: self.certs,
            cert_format: self.cert_format,
            p12_password: self.p12_password,
            system_roots: self.system_roots,
            tls_name: self.tls_name,
            insecure: self.insecure,
            bind_dn: self.bind_dn,
            password,
            allow_empty_password: self.allow_empty_password,
            whoami: self.whoami,
            search: self.base.map(|base| SearchParams {
                base,
                filter: self.filter,
                scope: self.scope,
                attrs: self.attrs,
                limit: self.limit,
            }),
            timeout_secs: self.timeout,
        })
    }
}

pub fn main() -> ExitCode {
    let cli = Cli::parse();
    let runtime = tokio::runtime::Runtime::new().expect("tokio runtime");
    let mut out = Stdout;
    let result = cli.into_options().and_then(|opts| {
        runtime.block_on(core::run(&opts, &mut out, &|path| {
            rpassword::prompt_password(format!("Password for PKCS#12 file {}: ", path.display()))
                .ok()
        }))
    });
    match result {
        Ok(()) => {
            println!("\nRESULT: SUCCESS");
            ExitCode::SUCCESS
        }
        Err(e) => {
            out.emit(Level::Fail, format!("{e:#}"));
            println!("\nRESULT: FAILED");
            ExitCode::FAILURE
        }
    }
}

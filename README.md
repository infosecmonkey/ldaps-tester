# ldaps-tester

A macOS tool, with both a GUI and a command line, that checks an LDAPS (or LDAP + StartTLS) server one step at a time:

1. **Trust anchors.** Loads the certificate you point it at (PEM, DER/`.cer`, or PKCS#12 `.p12`/`.pfx`) and prints its details.
2. **TCP.** Resolves the name and opens the port, so a firewall problem shows up as a firewall problem.
3. **TLS.** Prints the chain the server presents and says whether it is trusted. If it isn't, it says why: unknown issuer, wrong name or expired.
4. **Bind.** Does a simple bind, either anonymous or with a DN/UPN. Active Directory error codes are decoded (`52e` means wrong password, `775` means locked out, and so on).
5. **Optional.** A WhoAmI operation and a test search.

On the command line, the last line is `RESULT: SUCCESS` or `RESULT: FAILED`, and the exit code is 0 or 1, so you can use it in scripts.

## Build

```bash
cargo build --release
```

The binary is `target/release/ldaps-tester`. To put it on your PATH:

```bash
cp target/release/ldaps-tester /usr/local/bin/
```

To build a double-clickable macOS app at `dist/LDAPS Tester.app`, which you can drag to /Applications:

```bash
./scripts/make-app.sh
```

If both Rust macOS targets are installed (`rustup target add aarch64-apple-darwin x86_64-apple-darwin`), the app is a universal binary that runs on Apple Silicon and Intel Macs.

Ready-built app bundles are on the [Releases](https://github.com/infosecmonkey/ldaps-tester/releases) page. They are signed ad hoc, not notarized, so the first time you open one macOS will refuse. Right-click the app and choose **Open**, or run:

```bash
xattr -dr com.apple.quarantine "/Applications/LDAPS Tester.app"
```

## GUI or CLI

It's one binary:

- **GUI:** run `ldaps-tester` with no arguments, or `ldaps-tester gui`, or open `LDAPS Tester.app`.
- **CLI:** run it with any options, for example `ldaps-tester -H dc01 ...`.

In the GUI, fill in the form on the left and click **Run test** (or press ⌘ + Return). The steps appear on the right, colour-coded.

- **Add certificate…** opens a file picker for PEM, CER, DER, P12 or PFX files. You can also drop files onto the window. A PKCS#12 password field appears when you add a `.p12` or `.pfx`.
- **Copy CLI command** puts the matching command line on the clipboard, without passwords (the CLI asks for those). Use it to turn a test you set up in the GUI into a script.
- **Copy log** copies the results as plain text, for a ticket or an email.
- The form is remembered between launches. Passwords are never saved.

## CLI usage

**Full reference: [docs/CLI.md](docs/CLI.md).** It covers every option with its default, password handling, sample output, exit codes, scripting examples, troubleshooting by error message, and LDAP/AD error codes.

```bash
# LDAPS to a domain controller, trusting the enterprise root CA, binding with a UPN
ldaps-tester -H dc01.corp.local -c corp-root-ca.cer -D svc_ldap@corp.local

# Connect by IP, but check the certificate against the DC's hostname
ldaps-tester -H 10.0.0.10 --tls-name dc01.corp.local -c ca.pem -D svc_ldap@corp.local

# CA taken from a PKCS#12 bundle, StartTLS on 389, then WhoAmI and a search
ldaps-tester -H ldap.example.com --starttls -c bundle.p12 \
    -D 'cn=admin,dc=example,dc=com' --whoami -b 'dc=example,dc=com' -f '(uid=jdoe)' -a cn,mail

# Just see what certificate the server presents, with no trust and an anonymous bind
ldaps-tester -H 10.0.0.10 -k
```

If you leave out the password, the tool asks for it without echoing it. You can also set it in the `LDAP_BIND_PASSWORD` environment variable. PKCS#12 passwords come from `--p12-password` or `LDAPS_P12_PASSWORD`. If neither is set, the tool tries an empty password and then asks.

| Option | Meaning |
|---|---|
| `-H, --host` | Server hostname or IP address |
| `-p, --port` | Port. Default is 636, or 389 with `--starttls` |
| `--starttls` | Connect with plain LDAP and upgrade using StartTLS |
| `-c, --cert FILE` | Certificate to trust. Repeat for several files |
| `--cert-format pem\|der\|pkcs12` | Use this format instead of detecting it |
| `--p12-password` | Password for the PKCS#12 file |
| `--system-roots` | Also trust the macOS system roots. This is the default when no `-c` is given |
| `--tls-name NAME` | Name to check the certificate against, also sent as SNI |
| `-k, --insecure` | Accept any certificate, but still report what would have failed |
| `-D, --bind-dn` | Bind DN or UPN. Leave it out for an anonymous bind |
| `-w, --password` | Bind password. Environment variable: `LDAP_BIND_PASSWORD`. Asked for if missing |
| `--allow-empty-password` | Send a DN with an empty password (refused by default, see Notes) |
| `--whoami` | Run WhoAmI after the bind |
| `-b, --base DN` | Run a test search under this base |
| `-f, --filter` | Search filter. Default is `(objectClass=*)` |
| `--scope base\|one\|sub` | Search scope. Default is `sub` |
| `-a, --attrs` | Attributes to return, comma separated. Default is all |
| `--limit N` | Maximum entries returned. Default is 5 |
| `-t, --timeout` | Seconds allowed for the connection and for each operation. Default is 10 |

Exit codes: `0` success, `1` test failed, `2` invalid command line.

## Which certificate should I load?

- **The issuing CA (recommended).** This is the root CA, or the CA certificate that issued the server's certificate. The tool validates the full chain and checks that the name matches, the same way a real client does.
- **The server's own certificate.** This also works. If the certificate the server presents is byte-for-byte the file you loaded, it is accepted as a *pin*, and the tool shows what full validation would have said.
- **`.cer` files** can be PEM or binary DER, depending on which tool exported them. The format is detected from the file contents.
- **PKCS#12 bundles** are read for their certificates only. Any private key inside is ignored. Modern AES-encrypted files (OpenSSL 3, recent Windows) and older 3DES-encrypted ones both work.

## Notes

- Binding with a DN and an empty password is refused unless you pass `--allow-empty-password`. LDAP servers, Active Directory included, treat that as an *unauthenticated bind* and report success without checking anything.
- If you connect by IP, the certificate needs an IP SAN for that address. Otherwise, pass `--tls-name` with the hostname the certificate was issued to. The tool still connects to the IP you gave.

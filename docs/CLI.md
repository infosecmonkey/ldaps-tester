# ldaps-tester command-line reference

```text
ldaps-tester [OPTIONS] --host <HOST>
ldaps-tester            # no arguments: opens the GUI
ldaps-tester gui        # same
```

With any options, `ldaps-tester` runs on the command line. With none, or with `gui`, it opens the graphical window. The CLI and the GUI run the same test code, so they give the same results.

Contents: [Options](#options) · [Passwords](#passwords) · [What it does](#what-it-does) · [Output and exit codes](#output-and-exit-codes) · [Examples](#examples) · [Scripting](#scripting) · [Troubleshooting](#troubleshooting) · [Error code reference](#error-code-reference)

---

## Options

### Server

| Option | Default | Description |
|---|---|---|
| `-H, --host <HOST>` | *(required)* | Server hostname or IP address (IPv4 or IPv6). If a name resolves to several addresses, each is tried in turn. |
| `-p, --port <PORT>` | `636`, or `389` with `--starttls` | TCP port. |
| `--starttls` | off | Connect with plain LDAP, then upgrade the connection with the StartTLS extended operation. Without it, the connection is LDAPS (TLS from the first byte). |
| `-t, --timeout <SECONDS>` | `10` | Time limit for the TCP and TLS connection, and separately for each LDAP operation (bind, WhoAmI, search). |

### Trust and certificates

| Option | Default | Description |
|---|---|---|
| `-c, --cert <FILE>` | none | Certificate to trust. Repeat it to load several files. Accepts PEM (one certificate or a whole chain), DER or binary `.cer`, and PKCS#12 `.p12`/`.pfx`. See [Which certificate to load](#which-certificate-to-load). |
| `--cert-format <pem\|der\|pkcs12>` | detected | Use this format instead of detecting it. `.p12` and `.pfx` files are treated as PKCS#12. Other files are PEM if they contain `-----BEGIN`, otherwise DER, otherwise PKCS#12. |
| `--p12-password <PASSWORD>` | asked for | Password for PKCS#12 files. Environment variable: `LDAPS_P12_PASSWORD`. If neither is set, an empty password is tried first, and you're asked only if that fails. |
| `--system-roots` | off | Also trust the macOS system trust store. When no `-c` is given, the system store is used automatically. |
| `--tls-name <NAME>` | the `--host` value | Name the server certificate must match. It is also sent as SNI. Use it when you connect by IP but the certificate was issued to a hostname. The TCP connection still goes to `--host`. |
| `-k, --insecure` | off | Accept the server certificate even if it isn't trusted. The tool still runs normal validation and prints what *would* have failed. For diagnostics only. |

### Bind

| Option | Default | Description |
|---|---|---|
| `-D, --bind-dn <DN>` | anonymous | Bind identity: a full DN (`CN=svc_ldap,OU=Service,DC=corp,DC=local`) or, on Active Directory, a UPN (`svc_ldap@corp.local`). Leave it out for an anonymous bind. |
| `-w, --password <PASSWORD>` | asked for | Bind password. Environment variable: `LDAP_BIND_PASSWORD`. If `-D` is given without either, you're asked for it and nothing is shown as you type. |
| `--allow-empty-password` | off | Send a bind DN with an empty password. Without this flag it is refused, because servers treat it as an *unauthenticated bind* and return success without checking any credentials. That gives a false "it works". |

### After the bind

| Option | Default | Description |
|---|---|---|
| `--whoami` | off | Run the WhoAmI extended operation (RFC 4532) and print the identity the server says you are bound as. |
| `-b, --base <DN>` | no search | Run a test search under this base DN. All the options below apply only when `-b` is given. |
| `-f, --filter <FILTER>` | `(objectClass=*)` | LDAP search filter. |
| `--scope <base\|one\|sub>` | `sub` | Search scope: the base entry only, one level below it, or the whole subtree. |
| `-a, --attrs <LIST>` | all user attributes | Comma-separated attributes to return, e.g. `cn,mail,memberOf`. |
| `--limit <N>` | `5` | Maximum number of entries to return. Hitting the limit is reported as a note, not as a failure. |

### Other

| Option | Description |
|---|---|
| `-h, --help` | Show help and examples. |
| `-V, --version` | Show the version. |

---

## Passwords

Avoid `-w` on a shared machine: anything typed on the command line ends up in your shell history and is visible in the process list. Better options:

- Leave out `-w` and type the password at the prompt (nothing is shown as you type).
- In scripts, set `LDAP_BIND_PASSWORD` (and `LDAPS_P12_PASSWORD` for PKCS#12 files) from your secrets store.

The GUI never saves passwords. Its **Copy CLI command** button leaves passwords out of the command it produces.

---

## What it does

The test runs these steps in order and stops at the first one that fails:

1. **Loading trust anchors.** Reads each `-c` file and prints every certificate in it: subject, issuer, validity dates, SANs (the names it's valid for), whether it's a CA, and its SHA-256 fingerprint.
2. **TCP connection.** Resolves the name and connects, showing each address tried and how long the connection took.
3. **TLS handshake and certificate check** (or **StartTLS negotiation**). Prints the chain the server presents, then the verdict:
   - **trusted**: the chain leads to a loaded certificate (or a system root) and the name matches.
   - **pinned**: the server's own certificate is byte-for-byte one of the loaded files. The tool also shows what full validation would have said.
   - **insecure**: accepted only because of `-k`. It shows what would have failed.
   - **failed**: rejected, with a hint explaining why (see [Troubleshooting](#troubleshooting)).
4. **Bind.** A simple bind with the DN and password, or anonymous.
5. **WhoAmI** (with `--whoami`).
6. **Test search** (with `-b`). Prints each entry's DN and attributes. Binary attributes such as `objectGUID` are shown as a count of values.

---

## Output and exit codes

Each step starts with a numbered heading. The lines under it begin with a marker:

| Marker | Meaning |
|---|---|
| `✔` | The step succeeded |
| `!` | A warning: worth knowing, but not a failure (for example a pinned certificate, `-k` in use, or an address that refused before another worked) |
| *(indented, no marker)* | Details: certificate fields, hints, search results |
| `✘` | The failure that stopped the test |

The last line is always `RESULT: SUCCESS` or `RESULT: FAILED`.

| Exit code | Meaning |
|---|---|
| `0` | Every requested step succeeded |
| `1` | The test failed: connection, TLS, bind, WhoAmI or search, or an unreadable certificate file |
| `2` | Invalid command line (unknown option, missing `--host`, and so on) |

A warning does not change the exit code.

### Sample: success

```text
$ ldaps-tester -H 127.0.0.1 -p 3636 -c ca.pem -D "cn=admin,dc=test,dc=local" --whoami -b dc=test,dc=local -f "(uid=jdoe)" -a cn,mail
Password for cn=admin,dc=test,dc=local:
      Target: 127.0.0.1:3636 (LDAPS)

[1] Loading trust anchors
    ✔ ca.pem (Pem, 1 certificate)
      #1
        Subject : CN=Test Root CA
        Issuer  : CN=Test Root CA
        Valid   : Nov 29 10:50:59 2026 +00:00 -> Dec 29 10:50:59 2026 +00:00 (valid now)
        Type    : CA certificate, self-signed
        SHA-256 : 09:5F:3A:21:8D:19:E8:96:69:37:D6:29:98:1F:C0:F4:ED:EB:CB:96:5F:75:59:9D:F3:98:5B:F9:01:94:25:9B

[2] TCP connection
    ✔ connected to 127.0.0.1:3636 in 0 ms

[3] TLS handshake and certificate check
      server presented 1 certificate(s):
      #1 (server)
        Subject : CN=ldap.test.local
        Issuer  : CN=Test Root CA
        Valid   : Nov 29 10:50:59 2026 +00:00 -> Dec 29 10:50:59 2026 +00:00 (valid now)
        SANs    : DNS:ldap.test.local, DNS:localhost, IP:127.0.0.1
        Type    : end-entity certificate
        SHA-256 : 8C:86:25:8B:5A:45:F8:30:A4:D3:F7:EE:48:29:85:B6:46:9A:D6:D6:B3:15:BC:66:E2:EE:92:D8:D7:15:A9:88
    ✔ certificate chain trusted and valid for "127.0.0.1"
    ✔ secure connection established in 4 ms

[4] Bind
      simple bind as cn=admin,dc=test,dc=local
    ✔ bind successful in 5 ms

[5] WhoAmI
    ✔ authorization identity: dn:cn=admin,dc=test,dc=local

[6] Test search
      base: dc=test,dc=local  filter: (uid=jdoe)  scope: Sub
    ✔ 1 entry returned
      dn: uid=jdoe,dc=test,dc=local
        cn: John Doe
        mail: jdoe@test.local

RESULT: SUCCESS
```

### Sample: name mismatch

```text
$ ldaps-tester -H 10.0.0.10 -c ca.pem --tls-name dc01.corp.local -D svc_ldap@corp.local
...
[3] TLS handshake and certificate check
      verifying certificate against name: dc01.corp.local
      server presented 1 certificate(s):
      ...
      hint: the certificate is not issued for "dc01.corp.local".
            it is valid for: DNS:ldap.test.local, DNS:localhost, IP:127.0.0.1
            connect with one of those names, or keep the IP and set the TLS name to it.
    ✘ certificate verification failed: invalid peer certificate: certificate not valid for name "dc01.corp.local"; ...

RESULT: FAILED
```

---

## Examples

**LDAPS to a domain controller, trusting your enterprise root CA, binding with a UPN:**

```bash
ldaps-tester -H dc01.corp.local -c corp-root-ca.cer -D svc_ldap@corp.local
```

**The same, connecting by IP** (for example from a firewall's point of view, or when DNS isn't set up yet):

```bash
ldaps-tester -H 10.0.0.10 --tls-name dc01.corp.local -c corp-root-ca.cer -D svc_ldap@corp.local
```

**Bind with a full DN instead of a UPN:**

```bash
ldaps-tester -H dc01.corp.local -c corp-root-ca.cer -D 'CN=svc_ldap,OU=Service Accounts,DC=corp,DC=local'
```

**Look at the certificate a server presents, without trusting anything or logging in:**

```bash
ldaps-tester -H 10.0.0.10 -k
```

**Root and intermediate CAs in separate files:**

```bash
ldaps-tester -H dc01.corp.local -c root-ca.pem -c issuing-ca.pem -D svc_ldap@corp.local
```

**Trust a CA from a password-protected PKCS#12 export:**

```bash
LDAPS_P12_PASSWORD='…' ldaps-tester -H dc01.corp.local -c ca-export.pfx -D svc_ldap@corp.local
```

**StartTLS on 389, as some appliances use:**

```bash
ldaps-tester -H ldap.example.com --starttls -c ca.pem -D 'cn=reader,dc=example,dc=com'
```

**Check a user can be found, as an appliance doing LDAP authentication would look them up:**

```bash
ldaps-tester -H dc01.corp.local -c corp-root-ca.cer -D svc_ldap@corp.local --whoami \
  -b 'DC=corp,DC=local' -f '(sAMAccountName=jdoe)' -a cn,mail,memberOf,userAccountControl
```

**List the first 20 groups under an OU, one level deep:**

```bash
ldaps-tester -H dc01.corp.local -c corp-root-ca.cer -D svc_ldap@corp.local \
  -b 'OU=Groups,DC=corp,DC=local' --scope one -f '(objectClass=group)' -a cn --limit 20
```

**Allow longer for a slow WAN link:**

```bash
ldaps-tester -H dc-remote.corp.local -c corp-root-ca.cer -D svc_ldap@corp.local -t 30
```

---

## Scripting

Use the exit code, not the text. The text is meant for people to read and may change between versions.

**Check every domain controller:**

```bash
export LDAP_BIND_PASSWORD='…'   # better: read it from your secrets store
for dc in dc01 dc02 dc03; do
  if ldaps-tester -H "$dc.corp.local" -c corp-root-ca.cer -D svc_ldap@corp.local >/dev/null 2>&1; then
    echo "OK    $dc"
  else
    echo "FAIL  $dc"
  fi
done
```

**Save the full log only when a test fails:**

```bash
ldaps-tester -H dc01.corp.local -c ca.pem -D svc_ldap@corp.local > ldaps.log 2>&1 \
  && rm ldaps.log || echo "failed, see ldaps.log"
```

The tool asks for a password only when it needs one and none was given. In a non-interactive script, always set `LDAP_BIND_PASSWORD` (or use an anonymous bind) so it never waits at a prompt.

---

## Which certificate to load

| You have | Load it with `-c`? | What happens |
|---|---|---|
| The root CA that issued the server certificate | Yes, recommended | Full chain validation plus a name check, the same as a real client. |
| An intermediate (issuing) CA | Yes, together with the root, or alone if the server sends the rest of the chain | The chain is validated up to a certificate you loaded. |
| The server's own certificate | Yes | If the server presents exactly that certificate, it's accepted as a **pin**. The output warns that full validation would fail. Good for self-signed servers. |
| A full chain in one PEM file | Yes | Every certificate in the file is loaded. |
| A `.pfx` containing the server's private key | It works, but only the certificates are used | The private key is ignored. Prefer exporting just the CA certificate. |

On Windows, you can export the root CA from `certlm.msc` → Trusted Root Certification Authorities → right-click the certificate → All Tasks → Export. "DER encoded binary" and "Base-64 encoded" both work.

---

## Troubleshooting

| Message | Likely cause | What to do |
|---|---|---|
| `could not open a TCP connection … Connection refused` | Nothing is listening on that port | Check the port. On AD, 636 only listens once LDAPS is set up. |
| `… timed out` during TCP | A firewall is dropping the traffic, or the host is unreachable | Check the routing and firewall policy between you and the server. |
| `the server never presented a certificate` / `tls handshake eof` | The port speaks plain LDAP, or the server has no certificate to offer | For plain LDAP, try `--starttls` on 389. On AD, the DC needs a certificate with Server Authentication in its machine store. |
| `invalid peer certificate: UnknownIssuer` | The chain doesn't lead to anything you loaded | Load the root CA (and the intermediate if the server doesn't send it). The hint shows who issued the top of the chain. |
| `certificate not valid for name …` | You connected using a name or IP the certificate doesn't list | Use one of the names listed in the hint, or keep the IP and add `--tls-name`. |
| `certificate expired` / `not valid yet` | Dates are out of range | Renew the certificate, or check the clocks on both machines. |
| `cannot open PKCS#12 … MAC tag mismatch (wrong password?)` | Wrong PKCS#12 password | Check `--p12-password` / `LDAPS_P12_PASSWORD`. |
| `bind rejected: rc=49 invalidCredentials … Active Directory: wrong password` | Exactly what it says | See the AD codes below for the other variants. |
| `bind rejected: rc=8 strongerAuthRequired` | The server requires signing or encryption for binds | Use LDAPS or StartTLS (this tool always does, so check you're reaching the right server or port). |
| `empty password: …` | `-D` was given with an empty password | Give the real password, or use `--allow-empty-password` if you really mean to test an unauthenticated bind. |
| `search failed: rc=32 noSuchObject` | The base DN doesn't exist | Check `-b`. On AD it's usually `DC=corp,DC=local` style. |
| `search failed: rc=1 operationsError` on AD | The search was sent without a successful authenticated bind | Bind with `-D`. AD doesn't allow anonymous searches. |

---

## Error code reference

### LDAP result codes

| rc | Name | Typical meaning |
|---|---|---|
| 1 | operationsError | On AD: operation not allowed without an authenticated bind |
| 2 | protocolError | Malformed request, or an unsupported operation |
| 7 | authMethodNotSupported | The server doesn't accept simple binds |
| 8 | strongerAuthRequired | Signing or TLS is required |
| 13 | confidentialityRequired | TLS is required |
| 32 | noSuchObject | The base DN or entry doesn't exist |
| 34 | invalidDNSyntax | Malformed DN |
| 48 | inappropriateAuthentication | For example, an anonymous bind is not allowed |
| 49 | invalidCredentials | Bad DN or password (on AD, see the data code) |
| 50 | insufficientAccessRights | Bound, but not permitted |
| 51 / 52 | busy / unavailable | The server is overloaded or shutting down |
| 53 | unwillingToPerform | Refused by policy |

### Active Directory bind sub-codes

For `rc=49`, AD adds a `data XXX` code to its message. The tool translates it:

| data | Meaning |
|---|---|
| 525 | User not found |
| 52e | Wrong password (correct username) |
| 530 | Logon not permitted at this time |
| 531 | Logon not permitted from this workstation |
| 532 | Password expired |
| 533 | Account disabled |
| 701 | Account expired |
| 773 | User must reset password |
| 775 | Account locked out |

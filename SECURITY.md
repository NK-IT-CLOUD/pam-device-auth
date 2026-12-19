# Security Policy

## Supported versions

Only the latest stable point release receives security fixes. Upgrade with
`apt install --only-upgrade pam-device-auth` on Debian/Ubuntu, or
`sudo dnf install ./pam-device-auth-<version>.x86_64.rpm` with the new release
asset on Rocky Linux and Fedora.

| Version | Supported |
|---------|-----------|
| Latest stable release | Yes |
| Older releases | No, please upgrade |

## Security model

For interactive users (members of `access_group`), pam-device-auth requires two
independent proofs: an SSH key stored in the directory and an OIDC login
carrying the required role. Possession of only one factor is not enough.
Members of `service_account_groups` are a separate, single-factor tier for
automation and service accounts: they authenticate with the directory SSH key
only, with no OIDC step. Because that tier has only one factor, these accounts
should be pinned to known source IPs (see the `clients` allowlist below).

Identity (users, groups, home, SSH keys, sudo password) comes from an LDAP
directory via SSSD/NSS; pam-device-auth is the OIDC and IP-policy layer. The
authentication path never reads `/etc/shadow`, prompts for a local password,
or modifies local accounts. The separate root-run `--setup-ldap` command can
migrate a same-name local account to its directory identity; it lists the
accounts before `userdel`, sends no signal, and skips an account that still
has running processes.

- **Two factors, AND-combined**: `AuthenticationMethods publickey,keyboard-interactive:pam`
  for `access_group` members: the SSH key (served from the directory by
  `sss_ssh_authorizedkeys`) **and** the OIDC device grant are both required.
  `service_account_groups` members get `publickey`-only (see above). Root is
  `publickey`-only for a different reason: break-glass access that never
  depends on the directory or OIDC provider being reachable. The local
  accounts an admin names in `break_glass_users` are `publickey`-only for the
  same reason, and sshd reads no key for them from the directory
  (`AuthorizedKeysCommand none` in their `Match` block).
- **OIDC token validation**: JWT signatures verified via JWKS; issuer
  cross-validated against discovery to prevent MITM; audience, expiry,
  not-before and issued-at claims checked on every token (`exp` and `iat` are
  required; 60 s of clock skew are tolerated). Re-validated on the silent
  cached-refresh path too.
- **Authentication level**: with `required_acr`, a token whose `acr` claim is
  missing or not in the list is never accepted. After the device flow the
  login is denied; after a refresh the cached session is dropped and the
  device flow starts.
- **JWT algorithm/key-type binding**: RS256/384/512 requires RSA keys,
  ES256/384/512 requires EC keys on the curve of the algorithm (P-256, P-384,
  P-521); `alg=none` and HMAC rejected; prevents key-confusion.
  `allowed_algorithms` pins the accepted set.
- **JWT `kid` collision closed**: JWK entries with empty `kid` are dropped at
  JWKS fetch, and JWT headers without `kid` are rejected at verification.
- **OIDC endpoint transport enforcement**: production discovery, token, device
  authorization and JWKS URLs use HTTPS; the Go client verifies the server
  certificate, redirects are blocked, and endpoint hosts are pinned to the
  configured issuer host. Plain HTTP is accepted only for loopback development.
- **Directory revocation**: removing a user from the access group and its mapped
  OIDC access role denies new login after SSSD and identity-provider
  federation/cache updates. Existing SSH sessions are not terminated.
- **Two sudo tiers**: `admin_group` members sudo with the directory password via
  `pam_sss`, checked by an LDAP bind over TLS or, with `ldap.kerberos`, by the
  KDC (no local passwords or `/etc/shadow` to drift). `nopasswd_sudo_groups`
  is a separate, opt-in, admin-declared list of groups granted `NOPASSWD:ALL`
  through a managed sudoers file (`/etc/sudoers.d/pam-device-auth`, validated
  with `visudo -c` at write time). A group can be in both lists; NOPASSWD wins
  for members of both.
- **Directory `clients` IP allowlist**: a per-user `clients` attribute (IPs or
  CIDRs) in the directory is enforced in the PAM account phase (`--pam-acct`,
  invoked from `pam_sm_acct_mgmt`, not the auth phase) for every directory
  user, including key-only service accounts. It reads the attribute from the
  SSSD InfoPipe over `busctl`. If a user has no `clients` attribute set, they
  are unrestricted. **Fail-closed**: any lookup error (InfoPipe down, D-Bus
  timeout, malformed response) denies that login. Because the check runs for
  every directory user regardless of whether they have an allowlist
  configured, an SSSD/InfoPipe outage denies all directory-based logins, not
  only those pinned to specific IPs. **Only root and the accounts in
  `break_glass_users` are exempt**: root's account-phase check returns success
  before any SSSD/D-Bus access, so root login never depends on SSSD
  availability. A break-glass account is exempt only while it has an entry in
  `/etc/passwd`, comes from `break_glass_sources` when that is set, and its
  name does not resolve in the directory; when the directory knows the name,
  the login is denied. Every other local account is no login tier and fails
  the check closed, so a local `/etc/passwd` entry cannot bypass the IP policy
  of a same-named directory identity.
  `pam-device-auth --check` reports IP-pin posture and InfoPipe health.
- **KnownIPs capped at 20**: per-user IP list uses FIFO eviction to prevent
  unbounded cache growth.
- **Cache in tmpfs**: refresh tokens stored in `/run/pam-device-auth/`
  (mode 0700 root:root), cleared on reboot; atomic writes prevent partial reads.
  The cached-refresh fast path still requires the SSH key factor. From a known
  address it needs no new approval while the session at the identity provider
  lives: the helper refreshes the token and validates it again, so a revoked
  session or role ends it at the next login.
- **PAM module hardening**: fork/exec with bidirectional pipes (no popen, no
  shell), `clearenv` + whitelisted env, inherited-fd cleanup, `pipe2(O_CLOEXEC)`,
  SIGPIPE handling, symlink-protected (`O_NOFOLLOW`) log opening,
  sanitized log output (no tokens or unsanitized user input). The helper ends
  with the sshd process that started it (`PR_SET_PDEATHSIG`), and it stops when
  the SSH client goes away at the prompt.
- **Per-call deadline**: a single monotonic-clock deadline (stack-local, no
  process globals, no SIGALRM) covers the full child lifecycle: pipe reads via
  `poll()` and final `waitpid`. A child that hangs is killed and reaped. sshd
  runs the PAM conversation of each connection in a process of its own.
- **Log file `0640 root:adm`, regular file only**: the log contains PII
  (usernames, emails, IPs, roles). The helper and the C module open it with
  `O_NOFOLLOW` and `O_NONBLOCK` and write only to a regular file, so a
  symlink, a FIFO or a directory planted at the path is refused instead of
  followed or blocked on; mode bits beyond `0640` are removed. The package
  prepares the file through the helper (`--prepare-log`) on the open file,
  never through `chmod`/`chown` on the path. logrotate creates `0640 root adm`.
- **Setup-time injection guard**: `--setup-ldap` writes `/etc/sssd/sssd.conf`
  (0600 root). It rejects control characters in every `ldap` value, the bind
  password and the content of `bind_password_file` included, and
  LDAP-filter metacharacters in the base DNs and group names.
- **No cleartext directory bind**: `ldaps://` uses TLS, `ldap://` always uses
  StartTLS, both with `ldap_tls_reqcert = hard`; a Kerberos keytab bind over
  `ldap://` requires SASL sealing instead. No config value turns this off.
- **CGO-free static binary**: the Go helper links no native libraries, which
  shrinks the runtime dependency surface; the C PAM shim links `libpam` only.
- **Clean uninstall**: removing the package (`dpkg -r`/`--purge` or
  `dnf remove`, both driven by the same postrm script) restores
  `/etc/pam.d/sshd` from its backup, removes the sshd drop-in, and removes the
  managed sudoers file `/etc/sudoers.d/pam-device-auth`, so no NOPASSWD grant
  is left behind.

## Operator responsibilities

The security guarantees above depend on correct deployment:

- Protect the LDAP bind password (or `bind_password_file`, or the keytab) and
  keep `config.json` mode `0600 root:root`.
- Give the directory a certificate the host trusts (LDAPS or StartTLS), or use a
  Kerberos keytab bind with SASL sealing.
- Keep the SSH key and `clients` attributes writable for administrators only.
  In Active Directory, users can write the *Personal Information* attributes of
  their own account by default; see
  [docs/active-directory-setup.md](docs/active-directory-setup.md#who-can-write-the-key-and-the-allowlist).
- Make sure users cannot change the user name that the identity provider puts
  into `preferred_username`, and that it names the same person as the
  directory account of that name. The helper accepts a token only for the SSH
  login name equal to this claim; that comparison is the only link between the
  two accounts. Where users can rename themselves, an account that carries the
  required role can pass the OIDC step for somebody else's login name. In
  Keycloak leave **Edit username** off
  ([docs/keycloak-setup.md](docs/keycloak-setup.md#user-names)).
- Keep the OIDC provider, directory, host OS and SSH keys trusted and patched.
- Pin `allowed_algorithms` to the algorithm used by the provider.
- Review every `pam-device-auth --check` warning before activation.
- Keep a tested root SSH key outside LDAP/OIDC for emergency access.
- Treat members without `sshPublicKey` as intentionally unable to SSH; the
  preflight reports them as warnings.
- Configure network-level connection throttling where denial-of-service risk
  requires more than sshd's authentication limits.
- `service_account_groups` members are key-only (single factor): give each
  such account a `clients` IP allowlist in the directory so a leaked key
  alone is not enough to log in from anywhere.
- Monitor SSSD InfoPipe health (`pam-device-auth --check`); because the
  `clients` gate fails closed, an InfoPipe outage denies all directory-based
  logins, not just IP-pinned ones.

## Threat model

### Trust boundaries

| Boundary | Trust decision |
|---|---|
| SSH client → sshd/PAM/helper | Usernames, client IPs and terminal-facing provider data are untrusted and sanitized/validated. |
| Helper → OIDC provider | The configured issuer is trusted; TLS, discovery issuer, endpoint host and JWT claims/signature are validated. |
| Host → LDAP directory | The configured directory is trusted; the connection is certificate-verified LDAPS or StartTLS, or GSSAPI with SASL sealing. |
| Local root → authentication stack | Root controls PAM, sshd, config and token cache and is therefore fully trusted. |

### In scope

| Threat | Mitigation |
|--------|------------|
| Stolen SSH key (access_group user) | Insufficient alone: login also requires a valid OIDC token carrying `required_role` (factors are AND-combined). |
| Stolen SSH key (service_account_groups user) | This tier is single-factor by design; the mitigation is the `clients` IP allowlist, not a second factor. Pin these accounts. |
| Stolen OIDC credential | Insufficient alone: the directory SSH-key factor is still required. |
| Stolen refresh token from the host | Reading the cache normally requires root. The helper checks the username, issuer and client ID before using the token on a previously approved client IP. The directory `clients` allowlist further restricts source IPs in the PAM account phase. The refresh token itself is not cryptographically IP-bound. |
| Forged or modified OIDC token | JWT signature, issuer, client binding, lifetime, algorithm/key type and `kid` are validated. The OIDC provider itself remains trusted. |
| MITM on OIDC endpoints | HTTPS with normal certificate verification, blocked redirects and issuer-host pinning for discovered endpoints. |
| MITM on the directory | `--setup-ldap` writes no cleartext connection: LDAPS or StartTLS with `ldap_tls_reqcert = hard`, or a GSSAPI bind with SASL sealing. |
| Brute-force IP accumulation | KnownIPs capped at 20 per user (FIFO); new IPs require full device auth; the directory `clients` allowlist restricts source IPs in the account phase. |
| Login from an unapproved source IP | The directory `clients` allowlist is checked in the PAM account phase for every directory user (root exempt); non-matching source IPs are denied. |
| Local account standing in for a directory identity | Only root and the accounts an admin lists in `break_glass_users` log in with a local key. For a listed name sshd accepts no key from the directory (`AuthorizedKeysCommand none`), the auth phase denies the name whatever the directory says, and the account phase denies it when the directory knows it. `--setup-ldap` never migrates such an account, and `--check` fails on the collision. |
| sudoers left behind after removal | postrm deletes `/etc/sudoers.d/pam-device-auth` on both remove and purge, on deb and rpm. |
| Access revocation | Remove directory access membership and its mapped OIDC role; new login is denied after the relevant SSSD/provider caches update. Existing sessions require separate termination. |
| Disabled or expired Active Directory account | AD keeps such an account in its groups and leaves its key in place, and a key login never binds to the directory. The PAM account phase checks the declared profile against the installed directory profile and reads `userAccountControl` and `accountExpires` with `clients` for each AD login. It denies missing or conflicting profiles, disabled or expired accounts and unreadable state. Changes need a successful SSSD cache refresh against an up-to-date domain controller. |
| Log exfiltration | No tokens, passwords, or unsanitized user input in logs; log file `0640 root:adm`; `O_NOFOLLOW`. |
| Child process hang | Per-call monotonic deadline covering pipe reads + waitpid; the helper ends with the sshd process that started it. |
| Shell injection via PAM | No shell in auth path: fork/exec with pipes, no popen(). |
| sssd.conf injection via config | `--setup-ldap` rejects control characters in every `ldap` value (bind password and `bind_password_file` content included) and LDAP-filter metacharacters in the base DNs and group names. |
| Token accepted outside its validity window | Required `exp`, optional `nbf`, and required `iat` are checked, each with at most 60 seconds of clock skew. |

### Out of scope

- **A directory admin against a break-glass account**: whoever can create
  accounts in the directory can create one with a break-glass name. The local
  account's logins are then denied (fail closed) until one of the two is
  renamed, and `--check` reports it. Root's own key (`root_login` `"key"`) and
  the console do not depend on the directory.
- **Compromised server (root)**: if an attacker has root, all local auth is bypassed. This is a PAM module, not a full endpoint security solution. Root SSH is key-only by design (break-glass).
- **OIDC provider trust and availability**: the provider is a trusted authority.
  If it is compromised, an attacker may issue accepted tokens and roles. If it
  is unavailable, both new device authorization and known-IP refresh fail;
  non-root login fails closed. Root remains available by local key.
- **Directory availability**: if SSSD/LDAP is unreachable, affected users may
  not resolve via NSS and cannot log in; root stays key-only and unaffected.
  Separately, if SSSD resolves users but its InfoPipe/D-Bus responder is down,
  the account-phase `clients` check fails closed and denies every directory
  user, including ones with no IP allowlist configured; this is an accepted
  side effect of fail-closed IP enforcement, not a bug.
- **Client-side security**: the browser used for device authorization is outside our control.
- **Denial of service**: the PAM module limits each helper call, but it does not
  provide network-level rate limiting. sshd, firewalling or an upstream control
  must limit connection floods.

## Reporting a vulnerability

**Do not open public GitHub issues for security vulnerabilities.** Report them
privately, either through GitHub's private vulnerability reporting ("Report a
vulnerability" on the repository's Security tab) or by email to
security@nk-it.cloud.

Include the version (`pam-device-auth --version`), the relevant configuration
without secrets (never the `bind_password`), and steps or a test that shows the
problem.

We acknowledge a report within 7 days and aim to publish a fix within 90 days,
coordinating the disclosure date with the reporter.

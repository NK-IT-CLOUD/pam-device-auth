# Architecture

pam-device-auth is an OIDC device-authorization-grant backend for SSH. It is
composed of two cooperating processes and a file-backed session cache.

## Components

```
┌──────────────────┐   PAM    ┌──────────────────┐  fork+   ┌──────────────────┐
│                  │─────────▶│                  │─────────▶│                  │
│      sshd        │          │ pam_device_auth  │          │  pam-device-auth │
│                  │◀─────────│    .so  (C)      │◀─────────│     (Go helper)  │
└──────────────────┘  verdict └──────────────────┘   pipes  └──────────────────┘
                                                                      │
                                                             HTTPS    │
                                                                      ▼
                                                             ┌──────────────────┐
                                                             │    Keycloak      │
                                                             │  (OIDC provider) │
                                                             └──────────────────┘
```

| Piece | Path | Role |
|---|---|---|
| PAM module | `/usr/lib/security/pam_device_auth.so` (deb) or `/usr/lib64/security/pam_device_auth.so` (rpm) | Loaded by sshd, spawns the helper, mediates the PAM conversation (auth phase) and the account-phase IP gate |
| Helper binary | `/usr/local/bin/pam-device-auth` | Runs the OIDC flow and verifies the token in the auth phase (identity comes from SSSD/NSS); in the account phase, run as `--pam-acct`, checks the directory `clients` IP allowlist |
| Config | `/etc/pam-device-auth/config.json` | Issuer, client_id, roles, claims, LDAP block (access/admin/service/nopasswd groups) |
| Session cache | `/run/pam-device-auth/<user>.json` (tmpfs, `0700 root:root`) | Refresh token + authorized IPs, cleared on reboot |
| Log | `/var/log/pam-device-auth.log` (`0640 root:adm`) | Auth events, failures, lifecycle |

The package is built with a single [nfpm](https://nfpm.goreleaser.com/) manifest
(`nfpm.yaml`) that produces both the `.deb` and the `.rpm`, so the two
distro packages come from the same file list with per-format overrides
(the `.so` install path differs, everything else is shared). Distro
differences at setup time (Debian/Ubuntu vs. Rocky Linux and Fedora: package
names, the command that marks packages as manually installed, `pam-auth-update`
vs. `authselect`, CA bundle path, the paths of `sss_ssh_authorizedkeys` and
`sssd_ifp`, PAM template, sshd unit) are resolved once in `internal/distro`
into a `Profile` struct, so `--setup-ldap`, `--check` and `--enable` branch on
data instead of on distro name. `distro.Detect` reads `ID` and `VERSION_ID`
from `/etc/os-release` and accepts exactly the supported table:

| `ID` | `VERSION_ID` | Profile |
|---|---|---|
| `ubuntu` | 24.04 or later | debian |
| `debian` | 13 or later | debian |
| `rocky` | 9.x, 10.x | rhel |
| `fedora` | 44 or later | rhel (with `dnf -y mark user`) |

Anything else, including an unparsable `VERSION_ID`, is an error
(`ID_LIKE` is not read); `--setup-ldap`, `--check` and `--enable` call it
before they read the config. The package's `preinst` checks the same table
before any file is unpacked, and `postinst`/`postrm` take the sshd unit from
the same `ID` values.

## Authentication model

Non-root SSH access for interactive users requires **both** factors (OpenSSH
`AuthenticationMethods publickey,keyboard-interactive:pam`, where the comma means AND):

- **`publickey`**: sshd fetches the user's key from the directory via
  `AuthorizedKeysCommand /usr/bin/sss_ssh_authorizedkeys` (SSSD `ssh` responder,
  `ldap_user_ssh_public_key`, `sshPublicKey` unless `ldap.attributes.ssh_key`
  names another attribute).
- **`keyboard-interactive`**: `pam_device_auth.so` runs the OIDC Device
  Authorization flow and validates the token (required role, and the accepted
  `acr` values when `required_acr` is set). The source-IP
  `clients` allowlist is enforced in the PAM account phase, not here.

Identity, groups, home directory and the sudo password come from the directory
via SSSD/NSS. The authentication path never reads `/etc/shadow`, never prompts
for a local password, and never modifies accounts. The separate, operator-run
`--setup-ldap` command can migrate a pre-existing local account that shadows a
directory user; see [Directory Mode Setup](ldap-directory-setup.md#migration-on-existing-hosts-important).

### Two group axes

Access control runs on two orthogonal group axes in the `ldap` block of
`config.json`, not one:

- **SSH auth tier**: `access_group` (key + OIDC, the interactive path above)
  and the opt-in `service_account_groups` (key-only, no OIDC: automation and
  service accounts that cannot complete a browser device flow). A user needs
  membership in at least one of these groups; the SSSD access filter ORs them
  so either grants login.
- **Sudo tier**: `admin_group` (password sudo via `pam_sss`) and the opt-in
  `nopasswd_sudo_groups` (`NOPASSWD:ALL`, written to the managed sudoers file
  `/etc/sudoers.d/pam-device-auth`).

The two axes are independent: a user can be in a service-account group (no
OIDC) and still be in `nopasswd_sudo_groups`, or in `access_group` without any
sudo group at all. Any new LLDAP group used here needs a POSIX `gidNumber` or
SSSD will not resolve it.

> **Root break-glass:** `Match User root` overrides to `AuthenticationMethods
> publickey` against root's local `authorized_keys` and sets
> `AuthorizedKeysCommand none` so a key miss never queries SSSD.
>
> **Named break-glass accounts:** the local accounts in `break_glass_users` get
> a `Match User` block of their own, in front of every other `Match` block:
> `AuthenticationMethods publickey`, their local `authorized_keys` and
> `AuthorizedKeysCommand none`, so the directory can never supply a key for
> such a name. With `break_glass_sources` the block is limited to those
> addresses and a second block leaves every other address without a key
> source. See the
> [configuration reference](configuration-reference.md#break_glass_users).

Revocation: removing a user from the access group (or stripping their
`required_role`) denies the next login and sudo. The OIDC factor is mandatory,
and SSSD's access control (`ldap_access_filter`, or `simple_allow_groups` with
the `ad` profile) gates `pam_sss` services (login/sudo) independently, bounded
by the SSSD cache TTL. There is no local account to lock.

## Per-login flows

All flows are per-SSH-connection. sshd satisfies the `publickey` factor first
(directory key via `sss_ssh_authorizedkeys`), then invokes PAM for the OIDC
factor. The helper is spawned fresh each time; there is no long-running daemon.

### 1 · Known IP (silent fast path)

```
sshd ──► pam.so ──► helper:
  cache.Load(user) → session found
  clientIP ∈ session.KnownIPs  → true
  OIDC token refresh           → new access token
  JWT validate (iss, azp, exp, sig, kid, iat, role)
  role check                   → ssh-access present
  acr check (required_acr set) → acr in the list
  exit 0                       → PAM_SUCCESS
```

No browser and no password prompt: the user only completed the SSH key
handshake, and the OIDC token is refreshed and re-validated silently.

### 2 · New IP (or cache miss)

```
sshd ──► pam.so ──► helper:
  cache.Load(user)             → session missing / IP unknown
  Device Authorization Grant   → URL + user_code + verification_uri_complete
  print "Link / Code / QR" to SSH terminal (FLUSH)
  wait for Enter               → no answer (client gone): exit 1
  poll token endpoint (≤ cfg.AuthTimeout, default 180 s, first request at once)
  JWT validate                 → ok
  token.username == sshUser    → ok
  role check                   → ssh-access present
  acr check (required_acr set) → acr in the list
  cache.Save(session + clientIP)
  exit 0                       → PAM_SUCCESS
```

The home directory is created by `pam_mkhomedir` in the session phase; the
helper does not provision users or groups.

### 3 · Role / access revocation

After token validation the helper checks `HasRole(result.Roles,
cfg.RequiredRole)`. If the role is gone:

```
  cached login (flow 1):
    log.Error("Directory: access revoked for <user> on known IP <ip>: …")
    cache.Delete(sshUser)
  device login (flow 2):
    log.Error("Directory: access denied for <user>: …")
  print "Access denied: '<user>' lacks required role '<role>'."
  exit 2                        → hard deny (sshd won't retry)
```

After the device flow a token whose `acr` is missing or not in `required_acr`
is denied the same way, with the reason
`the token carries no authentication level (acr)` or
`authentication level "<acr>" is not accepted`. In the cached login the same
finding is no denial: the helper removes the cached session and goes on with
flow 2, where a new sign-in can reach the level.

Independently, SSSD's access control (`ldap_access_filter`, or
`simple_allow_groups` with the `ad` profile) denies `pam_sss` for login/sudo once
the user is removed from the group. No `usermod` is involved.

### 4 · OIDC transient failure on the fast path

Between a found cache and a fresh access token, several things can go wrong.
Every one of them is logged at WARN and leads to flow 2; what happens to the
cached session depends on what the failure says about it:

```
  RefreshToken → rejected by the IdP (HTTP 4xx except 408, 429)  → cache.Delete
  RefreshToken → network error, HTTP 5xx, 408 or 429             → cache kept
  JWKS fetch or token validation fails after the refresh         → cache.Delete
  fall through to flow 2 (full device auth)
```

The SSH key factor was already satisfied by sshd. The device flow is still
required. If the IdP is still unreachable, flow 2 also fails (PAM_AUTH_ERR).

## Account phase: the `clients` IP gate

`pam_sm_acct_mgmt` in `pam_device_auth.c` runs on every SSH login,
including key-only service accounts, independently of the auth-phase OIDC
flow above. It is wired into `/etc/pam.d/sshd` only, so `sudo` does not pass
through it; sudo is limited by the sudoers rule for `admin_group` and by the
SSSD access filter (`pam_sss` in the distribution's account stack). It enforces the
directory-provided `clients` source-IP/CIDR allowlist:

1. Root is exempt and returns `PAM_SUCCESS` immediately, before any fork or
   network activity. It is the one path that never touches the helper, SSSD,
   or the IdP. Local non-root users are not exempt because a same-named
   directory identity could otherwise bypass its IP policy; the exception is
   an account the admin lists in `break_glass_users`, which the helper
   decides in step 3.
2. For every non-root user, the module forks and `execl`s the helper as
   `pam-device-auth --pam-acct`. This run is non-interactive: there is no
   PAM conversation, so no pipes are wired to the child beyond the closed
   fd table; the module only waits for an exit code.
3. The helper (`cmd/pam-device-auth/acct.go`) reads `break_glass_users` and
   `break_glass_sources` from `config.json`, and only these two keys, then
   opens its log. If it
   cannot open `/var/log/pam-device-auth.log`, finds no regular file there or
   cannot remove mode bits beyond `0640`, there is no
   audit log for the decision: it sends the reason to syslog (`authpriv`,
   tag `pam-device-auth`, ending in `; denying`) and exits 3 without reading
   `clients`. A break-glass account is decided without the log as well and,
   when allowed, reported to syslog like root. With a log, a user listed in
   `break_glass_users` is allowed when it has an entry in `/etc/passwd`,
   `PAM_RHOST` is inside `break_glass_sources` (when set), and `getent -s sss
   passwd` does not answer with that name within 3 seconds; a name the
   directory knows is denied, a lookup without an answer is not. `clients` is
   never read for such an account. A user that the break-glass section of the
   sshd drop-in still names, but the config no longer lists, is denied as
   well: sshd accepted its local key without OIDC. For every other user the
   helper reads `clients` from the SSSD InfoPipe over D-Bus and compares
   it against `PAM_RHOST`. On AD the same call also requests account state.
4. The module waits up to 7 seconds (`ACCT_TOTAL_TIMEOUT_S`) for the
   helper. A timeout, a wait error, or any non-0/1 exit code (exit 3 for an
   unusable log, the helper crashed, `execl` itself failed) is treated as an
   infrastructure failure, logged as `acct_mgmt: helper exited <n> (infra
   failure) for user <user> from IP <ip> — denying login (fail-closed)`, and
   denies the login; exit 0 allows, exit 1 is a clean per-user deny.

For these users the helper checks `ldap.profile` against the separate
`directory-profile` record written during setup or upgrade. Only a recorded
LLDAP setup allows a missing `ldap` block. An invalid or conflicting profile
denies the login. AD uses one five-second request (`GetUserAttr sas <user> 3
clients adUserAccountControl adAccountExpires`). The account phase denies
disabled or expired accounts and unreadable state before checking the IP.
It never opens `sssd.conf` during a login. See
[Disabled and expired accounts](active-directory-setup.md#disabled-and-expired-accounts).

Fail-closed means an SSSD/InfoPipe outage denies every directory user, not
only the ones with a `clients` allowlist set, until InfoPipe recovers. Users
with no `clients` attribute at all are unrestricted (allow). `pam-device-auth
--check` reports IP-pin posture and InfoPipe health so operators can see this
before it becomes an outage. Full details, including the SSSD `ifp`
responder prerequisite (the `sssd-dbus` package on Debian, Ubuntu, Rocky Linux
and Fedora) and the matching semantics shared with the auth-phase
check, are in [ip-allowlist.md](ip-allowlist.md).

## C ↔ Go IPC protocol

The PAM module (`pam_device_auth.c`) spawns the helper via `fork` + `execl`
with two pipes wired to stdin/stdout in the **auth phase**
(`pam_sm_authenticate`). The account-phase call above does not use this
protocol: it has no conversation, just an exit code. The helper writes
lines terminated by `\n`; the module parses them and responds on the
helper's stdin.

### Line types

| Prefix | Direction | Meaning |
|---|---|---|
| `FLUSH:<text>` | helper → module | Flush all previously buffered info lines and display a visible `PAM_PROMPT_ECHO_ON` with `<text>`. User hits Enter (no password). |
| any other non-empty line | helper → module | Buffered as `PAM_TEXT_INFO`, flushed when the next `FLUSH:` arrives. Up to 64 lines buffered. |
| `\n` | module → helper | Enter response to a prior `FLUSH:` prompt (discarded). |

Directory mode never prompts for a password, so the C module has no `PROMPT:`/secret-relay path: only `FLUSH:` and buffered `PAM_TEXT_INFO`.

### Why batching

OpenSSH 10+ sshd does not render `PAM_TEXT_INFO` until a subsequent prompt
forces a conversation flush. Without `FLUSH:` the device-auth URL, code, and
QR would be invisible to the user until the helper exits. Batching groups
multiple info lines with a single prompt so sshd renders them as one block.

### Timeouts

The PAM module enforces a single per-call deadline of **300 s** over the
entire auth-phase child lifecycle (pipe reads + final `waitpid`). The
account-phase gate above has its own, much shorter, 7 s deadline since it
has no user interaction to wait on. On the auth-phase deadline:

1. read-loop's `poll()` returns zero → break
2. close pipes → child SIGPIPEs on next write, exits
3. `waitpid_until_deadline` polls with `WNOHANG` + 50 ms `nanosleep`
4. if the child is still alive, `SIGKILL` + blocking reap
5. helper program timed out after 300 s → `PAM_SYSTEM_ERR`

There is **no** `SIGALRM` or process-global state; all deadline state is
stack-local per PAM call. sshd runs the PAM conversation of each connection in
a process of its own, so two logins never share one. The module relies on that
in one place: it hands the user name and the client address to the helper
through the environment of that process.

sshd has its own limit for the whole login, `LoginGraceTime` (default 120 s,
counted from the moment the connection is opened). It is shorter than the
300 s above and, with the defaults, shorter than `auth_timeout`; when it
expires, sshd ends the login and the helper with it
([configuration reference](configuration-reference.md#auth_timeout)).

Both children of the module (auth phase and account phase) ask the kernel for
`SIGTERM` when the process that started them ends (`PR_SET_PDEATHSIG`). A
helper therefore ends when its sshd process ends, for example when the SSH
client disconnects while the helper waits for the approval. A helper that
waits at the prompt also stops by itself when its input closes.

### Exit codes (auth phase)

These map the auth-phase helper's exit code to the PAM result sshd sees.
The account-phase helper (`--pam-acct`) uses a different, simpler mapping:
exit 0 allows, exit 1 is a per-user deny, anything else (the helper itself
uses 3 for an unusable log) is treated as an infrastructure failure and
denies (see [Account phase](#account-phase-the-clients-ip-gate) above).

Before the auth-phase helper does anything else it opens its log; if it
cannot open it, finds no regular file at the path or cannot remove mode bits
beyond `0640`, it reports the reason to syslog
(`authpriv`, `...; denying login (fail closed)`) and exits 1 (`PAM_AUTH_ERR`).

| Helper exit | PAM result | Meaning |
|---|---|---|
| 0 | `PAM_SUCCESS` | Authenticated |
| 2 | `PAM_MAXTRIES` | Hard deny: no directory identity for the login name (also when the SSSD lookup fails), required role missing or revoked, or after the device flow an `acr` that is missing or not accepted; sshd does not retry |
| other | `PAM_AUTH_ERR` | Soft failure: the device flow failed or timed out, the token did not validate, the SSH client went away at the prompt, a config error, an unusable log |
| killed / timed-out | `PAM_SYSTEM_ERR` | Infrastructure failure |

## Session cache

`internal/cache/cache.go` manages one JSON file per user at
`/run/pam-device-auth/<user>.json` on tmpfs:

```json
{
  "username": "alice",
  "issuer": "https://sso.example.com/realms/myrealm",
  "client_id": "ssh-server",
  "refresh_token": "…",
  "known_ips": ["198.51.100.2", "192.0.2.5"]
}
```

- The file name is the user name with every byte outside `[A-Za-z0-9_-]`
  written as `%XX`: `alice.json`, `john%2Edoe.json` for `john.doe`. Every name
  of up to 64 bytes has a session, and no name can leave the directory
- Written atomically (`os.Rename` from a tmpfile)
- Before refreshing, the helper verifies username, issuer and client ID
  under the per-user lock. Missing or different bindings discard both the
  token and all known addresses and require a device login.
- `KnownIPs` capped at 20, FIFO eviction
- `tmpfiles.d` recreates the directory on boot; sessions do not survive reboot
- `cache.Delete` removes the file when the cached login finds the role gone,
  the identity provider rejects the refresh token, the refreshed token does
  not validate or does not meet `required_acr`, the file is corrupt, and when
  a device login ends without a refresh token

## Token validation guarantees

`internal/token/verify.go` applies, in order:

1. JWT shape (three base64url parts)
2. Header parses; `alg` is in the supported set (`RS256/384/512`,
   `ES256/384/512`); `none` is rejected explicitly
3. Header `kid` is non-empty and present in the JWKS map (empty-kid
   collision prevented at both fetch and verify)
4. Signature verifies under the matched key (algorithm-key type binding:
   RS* requires RSA, ES* requires ECDSA in raw JWS r||s form with the key on
   the curve of the algorithm: P-256 for ES256, P-384 for ES384, P-521 for
   ES512)
5. Issuer equals configured `issuer_url`
6. `azp` matches `client_id`; else `aud` contains `client_id`
7. `exp` is present and in the future; `nbf` (if present) is in the past
8. `iat` is present and not in the future (all three with 60 s of clock skew
   allowed)
9. `preferred_username` is present
10. Roles extracted from `realm_access.roles` + `resource_access.<client>.roles`
    (or from a custom `role_claim` path); `required_role` membership enforced
11. With `required_acr` set, `acr` is one of the listed values (exact match;
    checked next to the role in `checkDirectoryAccess`)

The source-IP `clients` allowlist is enforced separately in the PAM account
phase, not during token validation; see [ip-allowlist.md](ip-allowlist.md).

Violation at any step is logged and the helper exits 1 (soft fail) or 2
(hard deny for a missing role or an `acr` that is missing or not accepted).
One exception: when a refreshed token of the cached login fails the `acr`
check, the helper drops the cached session and starts the device flow.

## Process security

- PAM module runs in the sshd process, as root
- Helper is spawned as root (PAM context); inherits no extra fds beyond 0/1/2
  (all fds ≥ 3 closed in child pre-execl, up to the descriptor limit)
- Fork + execl uses no shell
- No password is read anywhere: directory mode is OIDC-only (the SSH key factor
  is handled by sshd, the sudo password by `pam_sss`), so the C module has no
  secret-input path
- `SIGPIPE` is ignored in the PAM parent to prevent the helper's exit from
  killing sshd
- The helper ends with the sshd process that started it (`PR_SET_PDEATHSIG`)
- No `setuid` helpers; no world-writable paths; cache dir is `0700`, config
  is `0600`, log is `0640 root:adm`

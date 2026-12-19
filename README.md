# pam-device-auth

[![CI](https://img.shields.io/github/actions/workflow/status/NK-IT-CLOUD/pam-device-auth/ci.yml?branch=main&label=CI)](https://github.com/NK-IT-CLOUD/pam-device-auth/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/NK-IT-CLOUD/pam-device-auth)](https://github.com/NK-IT-CLOUD/pam-device-auth/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![FOSSA Status](https://app.fossa.com/api/projects/git%2Bgithub.com%2FNK-IT-CLOUD%2Fpam-device-auth.svg?type=shield)](https://app.fossa.com/projects/git%2Bgithub.com%2FNK-IT-CLOUD%2Fpam-device-auth?ref=badge_shield)

**Browser sign-in as a second factor for SSH, with users, groups and keys in your LDAP directory**

pam-device-auth is a PAM module with a small helper that adds a second factor to
SSH. A user first proves possession of an SSH key. They then approve the login
with your identity provider in a browser, using the OAuth 2.0 Device
Authorization Grant (RFC 8628). Access is granted only when both steps succeed.

Accounts, groups, SSH keys and sudo permissions stay in your central LDAP
directory, so nothing is managed separately on each server.

[Install](INSTALL.md) ·
[Documentation](docs/README.md) ·
[Configuration](docs/configuration-reference.md) ·
[Changelog](CHANGELOG.md) ·
[Security](SECURITY.md)

## Why

SSH keys alone give you no second factor and no central place to switch a person
off. Local accounts and sudo passwords drift between servers, and an admin who
leaves has to be removed host by host.

pam-device-auth keeps the SSH key as the first factor and adds your identity
provider as the second. It moves accounts, keys, groups and sudo rights into the
directory you already run. Removing someone from a directory group stops their
new logins on every host, within SSSD's cache time (up to 10 minutes). Sessions
that are already open stay open.

## How it works

1. The user runs `ssh user@host`.
2. OpenSSH checks the user's public key, which it fetches from LDAP.
3. pam-device-auth displays a URL, a code and an optional QR code.
4. The user approves the login with the identity provider in a browser and
   presses Enter in the terminal.
5. pam-device-auth fetches the token and verifies it, the required role and,
   if configured, the authentication level.
6. The PAM account phase checks the group membership, the optional source
   IP allowlist and, with Active Directory, that the account is neither
   disabled nor expired.
7. The shell opens and the home directory is created if needed.

Later logins from a known IP can use a cached refresh token, so the user does not
open the browser every time. The SSH key is still required on every login.
`sudo` asks for the user's directory password. Root uses only its local SSH key
and never depends on LDAP or OIDC.

### Security layers

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/auth-flow-dark.svg">
  <img alt="A non-root SSH login passes three layers on the SSH host. Layer 1: sshd accepts only a public key that SSSD fetches from the directory, LLDAP or Active Directory; local authorized_keys files are ignored. Layer 2: pam-device-auth runs the OIDC sign-in with the identity provider, through a device flow or a cached refresh, and checks the token, the role and the optional authentication level locally. Layer 3: the PAM account phase checks the per-user source-IP allowlist and the group membership. Service accounts use only their directory key and skip layer 2. Root uses only its local SSH key. A failure in any layer ends the login. SSSD reads the directory over LDAPS, StartTLS or a Kerberos-sealed connection." src="docs/assets/auth-flow-light.svg" width="100%">
</picture>

Every non-root login passes three independent layers. A failure in any of them
ends the login. pam-device-auth writes its denials in layers 2 and 3 to
`/var/log/pam-device-auth.log`. `sshd` logs a rejected key in layer 1, and a
login refused for missing group membership is logged by `pam_sss` in the
system journal.

| Layer | Enforced by | What it checks |
|---|---|---|
| 1. SSH key | `sshd` with `sss_ssh_authorizedkeys` | The public key comes from the directory (`sshPublicKey`, or the attribute named in `ldap.attributes.ssh_key`). Local `authorized_keys` files are ignored for non-root users. |
| 2. OIDC sign-in | `pam_device_auth.so` (keyboard-interactive) | The user resolves through SSSD. Browser approval through the Device Authorization Grant, or a silent refresh from a known source IP. Token signature, issuer, `azp`/`aud`, `exp`/`nbf`/`iat`, `kid`, username equal to the SSH user, the required role and, with `required_acr`, the authentication level (`acr`). |
| 3. Account phase | `pam_device_auth.so`, which runs `pam-device-auth --pam-acct`, and `pam_sss` | The `clients` source-IP allowlist, which fails closed when it cannot be read. With Active Directory, the account state: a disabled or expired account is denied. Membership in the access group or a service-account group. |

Service accounts skip layer 2 only: they still need their directory key and pass
layer 3. Root logs in with its local SSH key only. It skips layer 2, and the
account phase lets it through before it asks the helper or SSSD, so root keeps
working when LDAP, SSSD or the identity provider is down. With `root_login` set
to `disabled`, root cannot log in over SSH at all.

#### Layer 2 in detail

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/oidc-sign-in-dark.svg">
  <img alt="After the SSH key is accepted, pam-device-auth checks that the user resolves through SSSD. With a cached session for the same source IP it refreshes the token at the identity provider's token endpoint; otherwise it runs the device flow, where the user opens a link in the browser, signs in, approves the code and presses Enter. A rejected refresh, a refreshed token that fails validation or an authentication level that is not accepted clears the cache and falls back to the device flow; a network error keeps the cache and falls back as well. The token is validated locally against the JWKS, which is cached for 10 minutes: signature, issuer, azp or aud, exp, nbf, iat, kid, the username, the required role and the optional authentication level. A missing role ends the login, and so does an authentication level that is not accepted after the device flow. Layer 3 follows." src="docs/assets/oidc-sign-in-light.svg" width="100%">
</picture>

The cache holds the refresh token in tmpfs (`/run/pam-device-auth/`, `0700 root:root`)
and is cleared on reboot. A refresh that the identity provider rejects, a
refreshed token that fails validation and, with `required_acr`, one without an
accepted authentication level remove the cached session; the login continues
with the device flow. After a network error the session stays and the login
continues with the device flow as well. A missing role ends the login on both
paths.

## Features

- Two factors for every interactive login: a key from the directory and an
  OIDC sign-in. The key is needed for every login and the token is checked
  again each time; a known address needs no new approval while the session at
  the identity provider lives.
- Any OIDC provider that supports the device grant. Keycloak with
  [LLDAP](https://github.com/lldap/lldap) or Samba AD is the tested setup, and
  templates for Auth0, Okta and Authentik are included.
- LLDAP or Active Directory as the directory. For AD, `--setup-ldap` writes an
  SSSD configuration with ID mapping, nested groups and attributes of your
  choice for the SSH key and the allowlist, over LDAPS, StartTLS or a Kerberos
  keytab bind. There is no cleartext option.
- An optional check of the authentication level the identity provider reports
  (`required_acr`), so a token from a weaker sign-in is refused.
- Silent re-login from a known source IP with a cached refresh token.
- Access control through directory groups, with sudo either by directory password
  or passwordless for selected groups.
- Key-only service accounts for automation, in their own directory group, without
  the browser step.
- An optional per-user source IP allowlist, enforced for service accounts too.
- A local root SSH key as an emergency path when LDAP or the identity provider is
  unavailable. `root_login` set to `disabled` refuses root SSH logins altogether.
- A preflight check (`--check`) that reports what would lock someone out before
  you activate anything.
- Packages for Debian and Ubuntu (`.deb`, APT repository) and for Rocky Linux
  and Fedora (`.rpm`). The Go helper is a static binary without CGO.

## What you need

- One of the supported platforms on amd64, with OpenSSH 9.6+:

  | Distribution | Versions |
  |---|---|
  | Ubuntu | 24.04 and later |
  | Debian | 13 and later |
  | Rocky Linux | 9 and 10 |
  | Fedora | 44 and later |

  Every other distribution or version is refused, including AlmaLinux, CentOS
  and other RHEL clones: the package does not install, and `--setup-ldap`, `--check` and
  `--enable` stop with
  `unsupported distribution "<ID> <VERSION_ID>" (supported: ubuntu >= 24.04, debian >= 13, rocky 9/10, fedora >= 44)`.
- An LDAP directory such as LLDAP, or an Active Directory, holding each user's
  group membership and SSH public key. LLDAP users also need a Unix ID; for
  Active Directory, SSSD derives it from the objectSid by default.
- An OIDC provider with the Device Authorization Grant enabled, such as Keycloak,
  Auth0, Okta or Authentik. It must serve its discovery, device authorization,
  token and JWKS endpoints from the issuer host and issue an access token with
  `preferred_username`, the configured role claim, and either `azp` or a
  matching `aud`.
  `preferred_username` must be the user's login name in the directory, and
  users must not be able to change it.
- A root SSH-key session during setup, so you can recover from configuration
  mistakes.

pam-device-auth configures SSSD and OpenSSH for this model. It does not replace
LDAP or your identity provider.

## Quick start

The steps below are the short version. [INSTALL.md](INSTALL.md) walks through
each one with the expected output.

### 1. Prepare the directory and the identity provider

- LDAP connectivity from the server over LDAPS or StartTLS, with the directory
  CA installed on the server.
- An access group such as `ssh-access` and an optional sudo group such as
  `ssh-admin`.
- `uidNumber`, `gidNumber` and `sshPublicKey` for every user who should log in.
  On unprivileged LXC containers, keep IDs below 65536.
- A public OIDC client with Device Authorization enabled and the access role
  included in its tokens.

LLDAP does not ship the POSIX and SSH attributes by default, so create them
before configuring the first host (tested with LLDAP 0.6.3):

| Schema | Attribute | Type | List | Value |
|---|---|---|---|---|
| Group | `gidNumber` | Integer | No | unique Unix group ID |
| User | `uidNumber` | Integer | No | unique Unix user ID |
| User | `gidNumber` | Integer | No | primary group ID, usually the access-group ID |
| User | `sshPublicKey` | String | No | complete OpenSSH public key |
| User, optional | `clients` | String | Yes | allowed source IPs or CIDRs |

Every group named in the config needs a `gidNumber`. SSSD drops a group without
one, so its members cannot log in and the sudoers rules never match. Groups stay
`groupOfNames`; do not convert them to `posixGroup`. Numbering, the data model and
the migration of existing hosts are in
[docs/ldap-directory-setup.md](docs/ldap-directory-setup.md). For an Active
Directory, follow [docs/active-directory-setup.md](docs/active-directory-setup.md)
instead.

### 2. Install

Use the APT repository (recommended). It pulls `sssd-ldap`, `libnss-sss`,
`libpam-sss` and `sssd-dbus` as recommended dependencies:

```bash
sudo install -d -m755 /etc/apt/keyrings
curl -fsSL https://apt.nk-it.cloud/gpg.key \
  | sudo gpg --batch --yes --dearmor -o /etc/apt/keyrings/nk-it-cloud.gpg
echo "deb [signed-by=/etc/apt/keyrings/nk-it-cloud.gpg] https://apt.nk-it.cloud/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/nk-it-cloud.list
sudo apt update
sudo apt install pam-device-auth
```

Or install a downloaded package: `sudo apt install ./pam-device-auth_<version>_amd64.deb`.
On Rocky Linux 9 or 10 or Fedora 44 or later, install the RPM release asset
instead: `sudo dnf install ./pam-device-auth-<version>.x86_64.rpm`.

### 3. Configure

Start from `configs/config.json`:

```bash
sudo install -m600 /dev/stdin /etc/pam-device-auth/config.json <<'JSON'
{
  "issuer_url": "https://sso.example.com/realms/myrealm",
  "client_id": "ssh-server",
  "required_role": "ssh-access",
  "sudo_role": "ssh-admin",
  "allowed_algorithms": ["RS256"],
  "ldap": {
    "profile": "lldap",
    "uri": "ldaps://ldap.example.com:636",
    "base_dn": "dc=example,dc=com",
    "bind_dn": "uid=nss-ro,ou=people,dc=example,dc=com",
    "bind_password": "<read-only bind password>",
    "access_group": "ssh-access",
    "admin_group": "ssh-admin",
    "service_account_groups": ["ssh-service"],
    "nopasswd_sudo_groups": ["ssh-admin-nopasswd"]
  }
}
JSON
```

`profile` is required: `lldap` for LLDAP, `ad` for an Active Directory. The
last two `ldap` fields are optional. Members of `service_account_groups` log
in with a directory key only, without the OIDC step, which suits automation
accounts. Members of `nopasswd_sudo_groups` get passwordless sudo. Leave both out
if you do not use those tiers.

### 4. Set up, check and activate

```bash
sudo pam-device-auth --setup-ldap   # SSSD + nsswitch + mkhomedir + sudoers + sshd drop-in (+ auto-migrate)
sudo pam-device-auth --check        # verify OIDC, SSSD, directory keys and effective sshd policy
sudo pam-device-auth --enable       # activate the PAM/sshd config (restarts sshd)
```

> **Activation order matters.** Populate every user's `sshPublicKey` in LDAP
> before `--enable`. Without it, non-root users cannot satisfy the key factor and
> are locked out. Root is unaffected.
>
> **Existing local accounts.** `--setup-ldap` migrates same-name local accounts
> that shadow a directory identity. It lists them, removes their local passwd and
> shadow entries, keeps their homes and local groups (except privileged ones
> such as `sudo`, `wheel`, `adm` and `docker`; the
> [full list](docs/ldap-directory-setup.md#migration-on-existing-hosts-important)
> is in the directory guide) and re-owns only the files of the old IDs. It sends no signal: an
> account with running processes is skipped with a warning, so stop them and
> run `--setup-ldap` again.

`--check` must report no `[FAIL]` items before activation. A `[WARN]` does not
block and can be intentional, for example an access-group member who is
deliberately not provisioned with an SSH key. The
[preflight example](INSTALL.md#5-preflight-check) shows the full output.

Commands: `--check`, `--setup-ldap`, `--enable`, `--migrate-config` (run by the
package on upgrade), `--prepare-log` (run by the package on install and
upgrade), `--pam-acct` (internal, used by the PAM account phase), `--debug`,
`--version`, `--help`. Any other argument is an error (`unknown argument`,
usage on stderr, exit status 64): a typo never runs as a login.

Every step of `--setup-ldap` is checked. A failed step aborts the setup with a
`FAIL:` line that names the command and its output, what the rollback of
`/etc/sssd/sssd.conf` did, and the changes that stay on the host. On Rocky
Linux and Fedora the setup stops before it writes a configuration file when
authselect reports a file that was changed outside of it: selecting the `sssd`
profile would overwrite that change.

## Configuration

`/etc/pam-device-auth/config.json` (root-only, `0600`):

| Field | Req | Description |
|-------|-----|-------------|
| `issuer_url` | yes | OIDC issuer URL (https) |
| `client_id` | yes | public OAuth2 client (device grant enabled) |
| `required_role` | yes | OIDC role required to log in (e.g. `ssh-access`) |
| `sudo_role` | no | admin-role label shown by `--check`; sudo enforcement uses `ldap.admin_group` |
| `allowed_algorithms` | no | pin accepted JWT `alg` (e.g. `["RS256"]` / `["ES256"]`); empty = any supported |
| `role_claim` | no | extra dotted/flat claim path for roles (supplements Keycloak realm/client roles) |
| `auth_timeout` | no | device-flow timeout, 30-240 s (default 180) |
| `show_qr` | no | `true`/`false`/omit (auto-detect client) |
| `root_login` | no | `key` (default) keeps root's local SSH key as the emergency path; `disabled` refuses every SSH login of root, so root is reachable only through a console |
| `required_acr` | no | accepted values of the token's `acr` claim (exact match); a token without `acr` or with another value is denied |
| `root_login_sources` | no | client IPs for which `--check` evaluates root's sshd policy (`Match Address` blocks) |
| `break_glass_users` | no | local accounts that log in with their own SSH key while LDAP, SSSD or the identity provider is down; never a directory login |
| `break_glass_sources` | no | client IPs and CIDR ranges the break-glass accounts may log in from (default: any) |
| `ldap` | setup and login | The account phase checks `profile` against the installed directory. Setup settings include `profile` (`lldap` or `ad`), `uri`, `base_dn`, `bind_dn`, `bind_password` or `bind_password_file` (none with a Kerberos keytab), `access_group`, `admin_group`; optional `ca_file`, `attributes`, `id_mapping`, `id_range`, `home`, `shell`, `kerberos`, `user_search_base`, `group_search_base`, `service_account_groups`, `nopasswd_sudo_groups` |

Keep `ldap.profile` in the runtime configuration. Only hosts with a recorded
LLDAP setup may omit the entire block. Before upgrading, check the
[profile and session changes](INSTALL.md#upgrade).

`--setup-ldap` reads `ldap.bind_password` or the file in
`ldap.bind_password_file` and writes the password into the root-only
`/etc/sssd/sssd.conf` for SSSD. Environment overrides exist only for
`issuer_url`, `client_id`, `required_role`, `sudo_role`, `role_claim` and
`auth_timeout`, through `PAM_DEVICE_AUTH_ISSUER`, `PAM_DEVICE_AUTH_CLIENT_ID`,
`PAM_DEVICE_AUTH_REQUIRED_ROLE`, `PAM_DEVICE_AUTH_SUDO_ROLE`,
`PAM_DEVICE_AUTH_ROLE_CLAIM` and `PAM_DEVICE_AUTH_TIMEOUT`. They apply to a
command run by hand and do not reach a login that sshd starts. They are
deprecated; 0.8.0 removes them. sshd's `LoginGraceTime` (default 120 s) bounds
the whole login, also the wait for the approval; see `auth_timeout` in the
reference. A key the loader does not know and an `allowed_algorithms` entry the
verifier does not support are reported: `--check`, `--enable` and
`--setup-ldap` stop on them, a login logs a warning and goes on. Every field is
described in [docs/configuration-reference.md](docs/configuration-reference.md).

### Group model

Two group axes are independent of each other:

- SSH login: `ldap.access_group` gets the normal key and OIDC login. Any group in
  `ldap.service_account_groups` logs in with the SSH key only, which is meant for
  automation and other service accounts. A user needs membership in one of the two
  to log in at all.
- sudo: `ldap.admin_group` gets password sudo through `pam_sss`. Any group in
  `ldap.nopasswd_sudo_groups` gets passwordless sudo (`NOPASSWD:ALL`), written to
  `/etc/sudoers.d/pam-device-auth` by `--setup-ldap`.

### Per-user IP allowlist

The optional `clients` LDAP attribute, or the one named in
`ldap.attributes.clients`, holds a per-user list of source IPs or CIDRs. The
PAM account phase (`--pam-acct`) enforces it on every login, including
key-only service accounts. It reads `clients` for the logging-in user from the SSSD
InfoPipe over `busctl`. Only root and the accounts named in `break_glass_users`
are exempt, because break-glass access must not depend on SSSD. Every other
local account is no login tier and fails the check closed.

The check fails closed: if the InfoPipe lookup for a directory user errors out,
that login is denied. An SSSD or InfoPipe outage therefore denies all directory
users, not only those with a `clients` value. `--check` reports both the IP-pin
posture and the InfoPipe health, so you can catch this before production. The
InfoPipe responder needs the `sssd-dbus` package on Debian, Ubuntu, Rocky Linux
and Fedora, and `--setup-ldap` installs it. The whole pipeline is described in
[docs/ip-allowlist.md](docs/ip-allowlist.md).

## Documentation

| Document | What it covers |
|---|---|
| [INSTALL.md](INSTALL.md) | Step-by-step install, preflight output, upgrade, uninstall, installed files |
| [docs/architecture.md](docs/architecture.md) | Components, request flows, the protocol between the C module and the Go helper, cache lifecycle |
| [docs/configuration-reference.md](docs/configuration-reference.md) | Every `config.json` field, with defaults and validation |
| [docs/keycloak-setup.md](docs/keycloak-setup.md) | Keycloak client, MFA in the device flow, roles, mappers, token lifetimes |
| [docs/ldap-directory-setup.md](docs/ldap-directory-setup.md) | Directory data model, host setup, migration of existing hosts, revocation |
| [docs/active-directory-setup.md](docs/active-directory-setup.md) | Active Directory: attributes, transport, Kerberos, UIDs in containers |
| [docs/ip-allowlist.md](docs/ip-allowlist.md) | The source IP allowlist from LDAP to the PAM account phase |
| [docs/operations.md](docs/operations.md) | Logs, monitoring, upgrades, failure modes |
| [docs/troubleshooting.md](docs/troubleshooting.md) | Symptoms and fixes |
| [CHANGELOG.md](CHANGELOG.md) | What changed in each release |

## Known limitations

- Revoking access ends new logins only. Sessions that are already open are not
  terminated.
- An SSSD or InfoPipe outage denies all directory users, because the source IP
  check fails closed.
- Root is not covered by the second factor. Its key-only login is the emergency
  path by design. If you do not want that path, set `root_login` to `disabled`;
  recovery then needs a console.
- Non-root local accounts are not a supported login tier. Users must exist in the
  directory.
- Keycloak with LLDAP or Samba AD is the tested combination. Auth0, Okta and
  Authentik have config templates but are not covered in depth.
- The packages are built for amd64.

## Security

The first factor is a key from the directory, the second an OIDC sign-in. The
key is checked on every login. So is the token: after a browser approval, or,
from a known address, after a refresh that needs no approval while the session
at the identity provider lives. The token is validated locally: signature,
issuer, `azp`/`aud`, `exp`/`nbf`/`iat`, required role, the optional
authentication level (`required_acr`), algorithm, key-type and curve binding
(RS and ES, 256/384/512), a required `kid`, and no `none` or HMAC.

- **Source IP allowlist.** Enforced in the PAM account phase for every login. Only
  root and the break-glass accounts are exempt.
- **Directory revocation.** Remove a user from the access group and from its
  mapped OIDC access role. New logins are denied after SSSD and identity-provider
  caches expire. Existing sessions are not terminated. With Active Directory,
  disabling the account or letting it expire denies its new logins as well,
  including key-only service accounts.
- **sudo.** Members of `ldap.admin_group` use the directory password through
  `pam_sss`. Members of `ldap.nopasswd_sudo_groups` get `NOPASSWD:ALL`. There are
  no local passwords or `/etc/shadow` entries to drift.
- **C PAM shim.** It uses fork and exec without a shell, `clearenv` with a
  whitelisted environment, `pipe2(O_CLOEXEC)`, SIGPIPE handling, a
  per-call timeout and log sanitization. The helper ends with the sshd process
  that started it.
- **Cache.** The refresh token lives in tmpfs at `/run/pam-device-auth/`
  (`0700 root:root`, cleared on reboot), and the list of known IPs is capped.
  Cached discovery and JWKS documents are read only from a root-owned directory,
  and never through a symlink.
- **Root break-glass.** Key-only, independent of OIDC, SSSD and LDAP. Switch it off
  with `root_login: disabled`.
- **Named break-glass accounts.** `break_glass_users` lists local accounts that
  log in with their local SSH key while the directory or the identity provider
  is down, from `break_glass_sources` only when that is set. A listed name is
  never a directory login on that host, and a directory account of the same
  name gets the login denied, never merged. See the
  [configuration reference](docs/configuration-reference.md#break_glass_users).
- **Uninstall.** Removing the package restores the original `/etc/pam.d/sshd`
  from `/etc/pam.d/sshd.original`, removes the sshd drop-in and deletes the
  managed `/etc/sudoers.d/pam-device-auth` file, so no `NOPASSWD` grant stays
  behind. Without a valid `sshd.original` the removal is refused while
  `/etc/pam.d/sshd` uses the module. SSSD stays configured, and the removal
  says so: directory users can then log in with their directory password if
  sshd allows password authentication. This applies to the `.deb` and the
  `.rpm`.

[SECURITY.md](SECURITY.md) has the threat model and how to report a
vulnerability.

## Building from source

```bash
# Go 1.26+, GCC, libpam0g-dev
sudo apt install build-essential libpam0g-dev
make build-all   # Go helper (CGO-free) + C PAM module
make test        # tests with race detector
make deb         # Debian package, built with nfpm from nfpm.yaml
make rpm         # RPM package, from the same nfpm.yaml
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow.

## License

[MIT](LICENSE)

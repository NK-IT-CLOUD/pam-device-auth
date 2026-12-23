# Install pam-device-auth

This guide takes a new host from an installed package to a verified two-factor
SSH login. pam-device-auth requires a working LDAP directory and OIDC provider;
it does not create those services for you.

For the overall login model, start with the [README](README.md). This guide
contains the complete host installation path and the required LLDAP/Keycloak
preparation. For an Active Directory, prepare the directory and the `ldap`
block as in [docs/active-directory-setup.md](docs/active-directory-setup.md);
the host steps below stay the same.

## Before you start

You need:

- Ubuntu 24.04 or newer, Debian 13 or newer, Rocky Linux 9 or 10, or Fedora 44
  or newer, on amd64. Every other distribution is refused: the package
  pre-install script stops before any file is unpacked, and `--setup-ldap`,
  `--check` and `--enable` exit with
  `unsupported distribution "<ID> <VERSION_ID>" (supported: ubuntu >= 24.04, debian >= 13, rocky 9/10, fedora >= 44)`;
- OpenSSH 9.6 or newer;
- root access and a working root SSH key;
- network access from the host to LDAP and the OIDC provider;
- an LDAP access group, for example `ssh-access`;
- an optional LDAP sudo group, for example `ssh-admin`;
- `uidNumber`, `gidNumber` and `sshPublicKey` for every user who should SSH;
- a public OIDC client with Device Authorization enabled and matching roles.

Keep a root SSH session open in a second terminal throughout setup. Root uses a
local key and is the recovery path if the non-root SSH policy is misconfigured.

Check the server version with:

```bash
sshd -V
```

On unprivileged LXC containers, keep directory UIDs and GIDs below 65536.

## 1. Install the package

APT is the recommended installation method:

```bash
sudo install -d -m755 /etc/apt/keyrings
curl -fsSL https://apt.nk-it.cloud/gpg.key \
  | sudo gpg --batch --yes --dearmor -o /etc/apt/keyrings/nk-it-cloud.gpg
```

Verify the downloaded key before trusting the repository. The published
signing-key fingerprint is:

```text
A66E 54ED 9E75 BF3D E610 2ED5 AE60 35D7 D6D3 1EB4
```

```bash
gpg --show-keys --with-fingerprint /etc/apt/keyrings/nk-it-cloud.gpg
```

If the fingerprint does not match, stop here: delete
`/etc/apt/keyrings/nk-it-cloud.gpg` and do not add the repository. Otherwise
continue:

```bash
echo "deb [signed-by=/etc/apt/keyrings/nk-it-cloud.gpg] https://apt.nk-it.cloud/apt stable main" \
  | sudo tee /etc/apt/sources.list.d/nk-it-cloud.list
sudo apt update
sudo apt install pam-device-auth
```

APT installs the SSSD integration packages as recommended dependencies. The
package deliberately does not activate PAM during installation, so an
unconfigured identity provider cannot lock you out.

To install a downloaded package instead:

```bash
sudo apt install ./pam-device-auth_<version>_amd64.deb
```

On Rocky Linux 9 or 10 or Fedora 44 or newer, install the RPM release asset
instead:

```bash
sudo dnf install ./pam-device-auth-<version>.x86_64.rpm
```

## 2. Prepare the directory and OIDC provider

Before touching sshd, confirm that:

1. LDAP is reachable from the host over LDAPS or StartTLS, and the directory
   CA is installed.
2. Every intended SSH user has a Unix UID, primary GID and valid SSH public key.
3. The access and sudo groups have Unix GIDs.
4. The OIDC client has Device Authorization enabled.
5. Tokens contain the required access role. Sudo authorization remains in
   the LDAP admin group.

For Keycloak, create a public client such as `ssh-server`, enable **Device
Authorization Grant**, disable client authentication, and disable the Standard,
Direct Access, Implicit and Service Account flows. Create the realm roles
`ssh-access` and `ssh-admin`, and keep the default `roles` client scope. When
Keycloak federates LDAP groups, assign the matching realm role to each imported
group under **Groups → Role mapping**. Tokens for access-group members must then
contain `ssh-access`. Mapping `ssh-admin` into the token keeps role reporting
consistent, but sudo itself is enforced by LDAP group membership through
`pam_sss` and `/etc/sudoers.d/pam-device-auth`.

The reference deployment is tested with LLDAP 0.6.3. Create these custom
attributes in **Attributes**:

| Schema | Attribute | Type | List | Value |
|---|---|---|---|---|
| Group | `gidNumber` | Integer | No | unique Unix group ID per group |
| User | `uidNumber` | Integer | No | unique Unix user ID |
| User | `gidNumber` | Integer | No | primary access-group ID |
| User | `sshPublicKey` | String | No | complete OpenSSH public key |
| User, optional | `clients` | String | Yes | allowed IPs/CIDRs |

Use LLDAP's built-in `uid` and `member` attributes. Groups remain
`groupOfNames`; SSSD uses `rfc2307bis`. `homeDirectory` and `loginShell` are not
required because `--setup-ldap` supplies them. Set `gidNumber` on every group
pam-device-auth references, not just the access and sudo groups: a group without
a `gidNumber` does not resolve through SSSD, so its members are locked out. That
includes the optional `service_account_groups` and `nopasswd_sudo_groups` groups
(see below). Set each user's primary `gidNumber` to the access-group ID.

For an optional source-IP restriction, set the multi-valued `clients` attribute
on the user in the directory. pam-device-auth reads it from SSSD in the PAM
account phase and denies logins from any address not on the list. A user without
a `clients` attribute is unrestricted. Only root and the accounts in
`break_glass_users` are exempt; every other local account fails closed.
See [docs/ip-allowlist.md](docs/ip-allowlist.md).

## 3. Configure pam-device-auth

Create `/etc/pam-device-auth/config.json` with mode `0600`. This example uses
Keycloak and an LDAPS directory:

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
    "admin_group": "ssh-admin"
  }
}
JSON
```

Adjust `allowed_algorithms` to the signing algorithm used by your provider.
`ldap.profile` is required: `lldap` for LLDAP, `ad` for an Active Directory.
Without it `--setup-ldap`, `--check` and `--enable` stop with
`config: ldap.profile is required ("lldap" or "ad")`.

The LDAP bind password is stored in the root-only config and written to
`/etc/sssd/sssd.conf` for SSSD. Use a read-only directory account.

The common fields are summarized in the
[README configuration table](README.md#configuration).

## 4. Configure the host

Run:

```bash
sudo pam-device-auth --setup-ldap
```

This command configures SSSD, NSS, automatic home creation, sudo and the sshd
drop-in. It can be rerun after configuration changes, but always review its
local-account migration output and warnings before continuing.

Before it changes anything, it checks the config, the login shell of
directory users (`ldap.shell`, `/bin/bash` when unset; it must exist and be
executable), refreshes the package index (on Debian and Ubuntu `apt-get
update`, which must succeed), installs and marks the SSSD packages and checks
that `sss_ssh_authorizedkeys` and the SSSD InfoPipe responder are in place.
Every later step is checked as well. A failed step aborts the setup with one
`FAIL:` line: the failed command and its output, what happened to
`/etc/sssd/sssd.conf` (the previous file restored, or the new one removed, and
sssd restarted on it once it was running on the new file), and after
`still in place on the host:` the changes the abort does not undo. A failed
local-account migration keeps the new `sssd.conf`, because the migrated
accounts resolve only through it. Fix the cause and run `--setup-ldap` again.

Important: if a local account has the same name but a different UID from a
directory user, `--setup-ldap` lists and migrates it. The local passwd/shadow
entry is removed; the home, the mail spool and the crontab are kept, and only
the files that belonged to the old IDs are re-owned. The user goes back into
its local groups except the privileged ones (`sudo`, `admin`, `wheel`, `root`,
`adm`, `shadow`, `disk`, `staff`, `docker`, `lxd`, `incus`, `libvirt`), which
the list of accounts names as `not carried over (privileged): …`. No process is killed: an
account with running processes is skipped with a warning; stop them and run
`--setup-ldap` again. Genuine local-only accounts and same-UID entries are not
changed.

Do not activate SSH yet. First run the preflight.

## 5. Preflight check

```bash
sudo pam-device-auth --check
```

Representative output with example names and counts:

```text
Config OK: issuer=https://sso.example.com/realms/myrealm client=ssh-server role=ssh-access sudo_role=ssh-admin
OIDC:
  [OK]   discovery reachable (device=https://sso.example.com/realms/myrealm/protocol/openid-connect/auth/device)
  [OK]   discovery answered in 80ms
  [OK]   issuer matches config
Directory (SSSD/NSS):
  [OK]   sss_ssh_authorizedkeys present (publickey factor source)
  [OK]   /etc/sssd/sssd.conf present
  [OK]   SSSD InfoPipe responder present: /usr/libexec/sssd/sssd_ifp
  [OK]   no SSSD socket unit competes with a responder from the sssd.conf services line
  [OK]   sssd.conf exposes the clients attribute to the InfoPipe (IP allowlist gate input)
  [OK]   sssd service active
  [OK]   ldap.uri is a single URI, transport LDAPS (no cleartext bind)
  [OK]   profile lldap
  [OK]   login shell /bin/bash is executable
  [OK]   access group "ssh-access" resolves via NSS (2 member(s)); SSSD↔LDAP↔CA path OK
  [WARN] 1 of 2 member(s) have NO sshPublicKey; locked out of non-root login until set: no-key-user
  [OK]   UIDs/GIDs of 2 directory user(s) exist in this host's ID map
IP allowlist (account-phase gate):
  [OK]   SSSD InfoPipe reachable (probed user=alice via busctl)
  [OK]   group "ssh-access": 1 IP-pinned, 1 unrestricted, 0 unreadable (of 2 member(s))
SSH daemon:
  [OK]   AuthorizedKeysCommand → sss_ssh_authorizedkeys (directory key = factor 1)
  [OK]   AuthorizedKeysCommand binary exists: /usr/bin/sss_ssh_authorizedkeys
  [OK]   non-root: publickey,keyboard-interactive:pam (2FA)
  [OK]   SSH factors per member: 2 with key and OIDC, 0 key-only (service groups)
  [OK]   UsePAM yes
  [OK]   KbdInteractiveAuthentication yes
  [OK]   root: publickey only (break-glass)
  [OK]   non-root: AuthorizedKeysFile none (directory key is the only publickey source)
  [OK]   UseDNS no (PAM receives the client IP for the IP allowlist)

Activation: not yet enabled; run 'pam-device-auth --enable' once checks are green.

Critical checks passed; 1 warning(s); review the [WARN] items.
```

Interpret the result as follows:

- `[FAIL]` is a blocker. Fix it before activation.
- `[WARN]` is non-blocking but must match the intended state. A missing key is
  acceptable only for a user who is deliberately not allowed to SSH.
- `[OK]` confirms live host state, not only JSON syntax.
- `[INFO]` names a limit of the check and is neither a warning nor a blocker.
  Profile `ad` prints one: an account that has the access group or a service
  group as its primary group is listed only once the host has resolved it
  ([Active Directory setup](docs/active-directory-setup.md#a-group-as-an-accounts-primary-group)).

`--enable` runs the same preflight and refuses to activate when a blocker exists.

## 6. Activate and test

Make sure the root recovery session is still open, then activate:

```bash
sudo pam-device-auth --enable
```

The command backs up `/etc/pam.d/sshd` to `/etc/pam.d/sshd.original`, enables
the PAM module and restarts sshd (`ssh.service` on Debian and Ubuntu,
`sshd.service` on Rocky Linux and Fedora). The backup is the first step: if it
fails, `--enable` stops before it writes the sshd drop-in or the PAM stack,
because without the rollback copy the package refuses to be removed (see
[Uninstall](#uninstall)). A missing `/etc/pam.d/sshd`, one that already uses
`pam_device_auth.so` while no backup exists, or an existing `sshd.original`
that is empty, has no `auth` or `@include` line or uses `pam_device_auth.so`
ends in
`FAIL: cannot back up /etc/pam.d/sshd to /etc/pam.d/sshd.original: no pristine PAM config: …; nothing was changed: restore /etc/pam.d/sshd from your distribution's openssh-server package, remove any /etc/pam.d/sshd.original that is not a copy of it, then run 'pam-device-auth --enable' again`.
A valid `sshd.original` from an earlier `--enable` is kept as it is.
Open a new terminal and test before closing the root session:

```bash
ssh <directory-user>@<host>
```

Expected behavior:

1. The directory SSH key is accepted.
2. A browser URL, code and optional QR code appear.
3. After approval, the shell opens.
4. A later login from the same IP normally uses silent refresh but still
   requires the SSH key.

Inside the session, verify identity and sudo:

```bash
id
getent -s sss passwd "$USER"
sudo -k
sudo id
```

Finally run `sudo pam-device-auth --check` again. It should report that
pam-device-auth is active and contain no unexplained warnings or failures.

## Upgrade

With the APT repository configured:

```bash
sudo apt update
sudo apt install --only-upgrade pam-device-auth
sudo pam-device-auth --check
```

On Rocky Linux and Fedora, install the new RPM release asset with
`sudo dnf install ./pam-device-auth-<version>.x86_64.rpm`. On a distribution
outside the supported list the upgrade stops in the pre-install script with
the unsupported-distribution message, and the installed version stays.

Keep a root session open until a fresh non-root login succeeds. Package upgrades
preserve `config.json`, PAM configuration and the installed sshd drop-in.

**Before upgrading to 0.9.1**, check that Active Directory hosts retain
`ldap.profile` set to `"ad"` in the deployed configuration. Keep an
explicit `ldap.profile` on hosts with externally managed SSSD as well.
The package records the existing managed domain's schema in
`/etc/pam-device-auth/directory-profile` without copying credentials. Only
a recorded LLDAP setup permits a runtime config without the `ldap` block.
A missing or inconsistent profile denies directory logins, and the package
prints a `WARNING` during the upgrade. Unattended upgrades write it only to
their log, so check the hosts beforehand. Local emergency accounts remain
independent of the profile. Run `sudo pam-device-auth --check` and test a
fresh login before closing the original session.

The first interactive login after this upgrade requires device authorization
because older session files lack an issuer and client binding. To apply the
local key lookup for root to an existing managed drop-in, verify the groups
and backup first, then run `sudo pam-device-auth --enable`. This installs the
packaged PAM stack and restarts sshd. On an LLDAP host with no `ldap` block,
the upgrade of the legacy root rule preserves existing service groups when the
drop-in matches the generated configuration. For other changes with service
groups, restore the full setup configuration and review custom `Match` rules
before running `--setup-ldap` and `--enable`.

On every install or upgrade that finds a `config.json`, the package runs
`pam-device-auth --migrate-config`. A config whose `ldap` block has no
`profile` (or `null` or `""`) gets
`"profile": "lldap"`; the original is kept as
`/etc/pam-device-auth/config.json.pre-0.7.0` with the same owner and mode, and
the package prints
`config: set ldap.profile = "lldap" (backup /etc/pam-device-auth/config.json.pre-0.7.0)`.
Indentation and key order of the rewritten file change (keys are sorted), the
values do not. A config that already sets `profile`, for example every Active
Directory host, is not touched. If the migration fails, the post-install
script fails with the reason; the config stays as it was. Fix it (for example
set `profile` by hand, or move an existing `config.json.pre-0.7.0` away), then
complete the upgrade with `sudo dpkg --configure -a`, or on Rocky Linux and
Fedora with `sudo dnf reinstall ./pam-device-auth-<version>.x86_64.rpm`
(`sudo dnf reinstall pam-device-auth` from a repository). The same finish
step applies when the post-install script fails for another reason: a missing
`config.json` on upgrade, or, with PAM active, a failing `sshd -t` or sshd
restart.

The package does not install
`/etc/ssh/sshd_config.d/10-pam-device-auth.conf`; only `--setup-ldap` writes
it, and `--enable` re-renders it when it does not reference the platform's
`sss_ssh_authorizedkeys` path, when its `PermitRootLogin` line does not fit
`root_login`, when the root block still inherits the directory key command,
or when its break-glass section is not the one
`break_glass_users` and `break_glass_sources` ask for. Both validate it with
`sshd -t` and roll back on rejection. The package changes one line of it: in a drop-in with
`LogLevel DEBUG1`, that line becomes `LogLevel VERBOSE` plus a `LogVerbose` line,
validated with `sshd -t`; if sshd rejects it, the previous drop-in is put back
and the post-install script fails. Hosts installed before the
v0.5.4 `AuthorizedKeysFile none` hardening must run
`sudo pam-device-auth --setup-ldap` again. The preflight warns when the old
policy is still effective.

If the check fails, keep the root session open, fix the reported blocker and
rerun it before testing a new non-root session.

## Service accounts & sudo tiers

Two optional fields in the `ldap` block of `config.json` add narrower tiers on
top of the default access/admin groups. Both are opt-in: leave them unset and
behavior is unchanged.

- `service_account_groups`: a list of LLDAP groups whose members authenticate
  SSH with the directory `sshPublicKey` only. There is no OIDC device flow for
  these logins. Intended for automation/service accounts, not interactive
  users.
- `nopasswd_sudo_groups`: a list of LLDAP groups granted passwordless sudo
  (`NOPASSWD:ALL`) in the managed sudoers file, in addition to `ldap.admin_group`
  (which still authenticates with the directory password).

A service account is an ordinary LLDAP user with a directory `sshPublicKey`,
placed in a group listed under `service_account_groups`. Set it up exactly like
an interactive OIDC user, except the group tells pam-device-auth's sshd
`Match Group` clause to treat the login as key-only and skip the OIDC step.

**gidNumber prerequisite:** any group referenced in `service_account_groups` or
`nopasswd_sudo_groups` needs a POSIX `gidNumber`, the same as the access and
sudo groups described above. Without it, SSSD cannot resolve the group over
NSS: `getent group <name>` and `id <user>` silently omit it, and the sshd
`Match Group` clause and the sudoers rule then never match. Set `gidNumber` on
the group in LLDAP before referencing it in `config.json`.

A service account is single-factor by design: the directory key is the only
check. Keep `service_account_groups` membership small and treat the
corresponding private keys as sensitive credentials. `nopasswd_sudo_groups`
grants sudo without a password prompt, so keep that membership small as well.
`sudo pam-device-auth --check` reports both tiers alongside the existing
access/admin checks.

Uninstall removes the tool-managed sudoers file, rolling back the admin-group
rule and any `nopasswd_sudo_groups` rules together. See
[Uninstall](#uninstall).

## IP allowlist (`clients`)

The multi-valued `clients` attribute (set on a user in LLDAP, [step
2](#2-prepare-the-directory-and-oidc-provider)) pins that user to a list of
source IPs/CIDRs. Leave it unset for a user and their login is unrestricted.

The allowlist is enforced for every SSH login in the PAM **account** phase,
independent of the authentication method: this covers key-only service
accounts as well as interactive OIDC users. Because a service account's key is
the only factor it has, pinning `clients` on it is a compensating control and
is recommended for every entry in `service_account_groups`.

**root is exempt.** The account-phase gate never applies to root, and it never
depends on SSSD/InfoPipe, so an SSSD outage cannot lock out the local
break-glass key.

**Named break-glass accounts are exempt too.** A local account listed in
[`break_glass_users`](docs/configuration-reference.md#break_glass_users) logs
in with its own SSH key and skips the `clients` read, as long as it has an
entry in `/etc/passwd` and the directory does not know its name. Use one when
you want an emergency login that is not root; the package does not create the
account.

**Fail-closed:** the gate is enforced through the SSSD InfoPipe (`ifp`
responder), which `--setup-ldap` configures automatically; it installs the
`sssd-dbus` package that provides the responder, and the helper reads it with
`busctl` from systemd. The account phase reads `clients` for
every directory user, so if InfoPipe is unavailable the lookup fails and the
login is denied. This denies **every directory user** at the account phase,
whether or not `clients` is set, until InfoPipe is restored. Only root and the
break-glass accounts are exempt (neither reads the InfoPipe), so the recovery
path stays open during an outage.

`sudo pam-device-auth --check` reports InfoPipe health and lists which
directory members are IP-pinned versus unrestricted, warning on service
accounts that have no `clients` value.

## Uninstall

Remove the package while keeping configuration:

```bash
sudo apt remove pam-device-auth
```

Remove the package and its managed configuration completely:

```bash
sudo apt purge pam-device-auth
```

On Rocky Linux and Fedora: `sudo dnf remove pam-device-auth` (there is no
separate purge).

Removal restores the original PAM sshd configuration from
`/etc/pam.d/sshd.original`, removes the managed sshd drop-in and the managed
sudoers file (`/etc/sudoers.d/pam-device-auth`, including any
`nopasswd_sudo_groups` rules), validates the sshd config with `sshd -t` and
restarts sshd. Removal and purge validate and restart sshd only when they
removed the drop-in or restored `/etc/pam.d/sshd`: a host that was never set
up or enabled, and a purge after a removal, leave sshd alone.
It deliberately does not undo directory-mode host configuration:
`/etc/sssd/sssd.conf`, NSS `sss` entries, pam_mkhomedir, directory identities
and home directories remain. Review and remove those separately only when
decommissioning the host.

With the drop-in gone, sshd is back on the distribution's settings while
directory users still resolve. If those settings allow password
authentication, a directory user can log in with the directory password
alone. The removal says so
(`sssd stays configured: directory users can log in over SSH with their directory password if sshd allows password authentication; …`);
check `PasswordAuthentication` in the sshd config, or remove
`/etc/sssd/sssd.conf` when the host should no longer know the directory.

The removal is refused while `/etc/pam.d/sshd` uses `pam_device_auth.so` and no
valid `/etc/pam.d/sshd.original` exists (missing, empty, without an `auth` or
`@include` line, or itself containing `pam_device_auth.so`):

```text
pam-device-auth: /etc/pam.d/sshd uses pam_device_auth.so and no valid /etc/pam.d/sshd.original exists; restore /etc/pam.d/sshd from your distribution's openssh-server package, then remove pam-device-auth
```

The package and sshd stay as they are. Restore `/etc/pam.d/sshd` from the
distribution's `openssh-server` package, then remove pam-device-auth again.

If `sshd -t` or the sshd restart fails during the removal, the removal fails
with the sshd error. Fix the sshd config and run
`sudo systemctl restart ssh.service` (`sshd.service` on Rocky Linux and
Fedora); with dpkg, run `sudo apt remove pam-device-auth` again to finish the
removal.

## Build from source

Building creates the same package used by the normal installation path:

```bash
sudo apt install build-essential libpam0g-dev golang-go
git clone https://github.com/NK-IT-CLOUD/pam-device-auth
cd pam-device-auth
make test
make deb
sudo apt install ./build/packages/pam-device-auth_<version>_amd64.deb
```

On Rocky Linux or Fedora, install the equivalent build dependencies with
`sudo dnf install pam-devel gcc golang` and run `make rpm` instead of `make deb`.
With a compiler before gcc 12 (Rocky Linux 9) the build prints one warning,
`_FORTIFY_SOURCE > 2 is treated like 2 on this platform`, and builds the PAM
module with level 2.

Using the package is safer than copying the binary and PAM module by hand because
it also installs tmpfiles, log rotation, configuration templates and removal
hooks. Development details are in [CONTRIBUTING.md](CONTRIBUTING.md).

## Migrating from keycloak-ssh-auth

Installing pam-device-auth preserves the old
`/etc/keycloak-ssh-auth/keycloak-pam.json` as
`/etc/pam-device-auth/keycloak-pam.json.migrated` and removes obsolete package
integration files. The old `keycloak_url` plus `realm` settings become one full
issuer URL:

```json
{
  "issuer_url": "https://sso.example.com/realms/myrealm",
  "client_id": "ssh-server",
  "required_role": "ssh-access"
}
```

Complete the LDAP block and current optional settings using the
[README configuration table](README.md#configuration), then follow steps 4
through 6 above.

## Troubleshooting

Start with:

```bash
sudo pam-device-auth --check
sudo tail -f /var/log/pam-device-auth.log
sudo journalctl -u ssh -f    # -u sshd on Rocky Linux and Fedora
```

If the preflight is green but login still fails, capture the helper log and SSH
journal from the same attempt. Check that the SSH username matches the OIDC
username, the access token contains the required role, the directory key is
valid, the server clock is synchronized and the source IP is allowed by the
user's `clients` attribute, if one is set.

| Symptom | Check |
|---|---|
| `Permission denied (publickey,keyboard-interactive)` | valid `sshPublicKey`, access-group membership, and effective sshd policy |
| OIDC URL does not appear | `/var/log/pam-device-auth.log`, SSH journal, issuer reachability |
| Username mismatch | OIDC `preferred_username` must exactly match the SSH username |
| Browser authorization repeats | cache permissions, provider refresh-token lifetime, and client IP detection |
| Sudo denied | membership in `ldap.admin_group`, SSSD status, and directory password |
| `Access denied` naming the authentication level (`acr`) | the `acr` client scope on the OIDC client and the values in `required_acr` ([docs/keycloak-setup.md](docs/keycloak-setup.md#require-a-strong-factor-in-the-browser)) |

## Installed files

| Component | Path |
|---|---|
| Helper | `/usr/local/bin/pam-device-auth` |
| PAM module | `/usr/lib/security/pam_device_auth.so` (deb), `/usr/lib64/security/pam_device_auth.so` (rpm) |
| Main configuration | `/etc/pam-device-auth/config.json` |
| sshd drop-in | `/etc/ssh/sshd_config.d/10-pam-device-auth.conf` |
| Sudoers drop-in | `/etc/sudoers.d/pam-device-auth` |
| PAM backup | `/etc/pam.d/sshd.original` |
| Log | `/var/log/pam-device-auth.log` |
| Token cache | `/run/pam-device-auth/` |

# pastemortem

A small status dashboard for a Debian server that writes its own maintenance report. Sign in, press **Copy report**, paste it into [Claude Code](https://claude.com/claude-code), and Claude does what the server needs, and only that.

The report lists what is wrong or outdated, and gives instructions that match. A healthy server's report says so and asks for no changes. With an outdated component it looks like this (shortened):

```text
Instructions: the user pastes this to have the updates and problems listed below handled.
Example maintenance summary
- Work directly over ssh myserver.
- Never print passwords, keys or tokens, including those in container settings and environment files.
- Outdated components: update each one listed, with a backup of its settings and data first. [...]
- Do not reboot. Do not accept or seed inventory items (the user runs sudo pastemortem-inventory). Do not touch firewall, SSH or web server config. If a fix needs any of these, ask first. [...]
- Last step: run sudo systemctl start pastemortem-collect.service, then confirm [...] that the updated items read up-to-date [...]
Outdated component: Gitea (installed 1.0.0, latest 1.0.1)
APT packages with upgrades listed: 0
Failed system units total: 0
```

## What it shows

- **Updates:** APT upgrades, held packages, and components installed by other means, compared with their latest GitHub release.
- **Services:** configured or automatically detected services that are stopped, failed or missing, and failed systemd units.
- **System:** disk, memory, load, uptime, certificate expiry, pending reboot, age of the package lists, public listeners.
- **Inventory drift:** accounts, cron jobs, systemd units, listeners, containers, executables, manually installed packages, `/opt` and web roots, compared with a baseline that you accept as root.
- **Fail2ban:** current bans and recent events, if it is installed.

The page opens on **Needs attention**. **Show all** lists everything.

## Before you use it

- The report asks Claude to change your server without stopping at every step. Read it before pasting, and keep backups that do not depend on it. The instructions are text, not a safeguard: what Claude can do is decided by the SSH account you give it and by your Claude Code permissions.
- The report contains host details such as component versions, failed units and your site addresses. Treat it as private.
- The collector runs as root. The web process does not, and has no network access of its own beyond the local socket.
- It makes requests to `api.github.com`, for configured components with a `repository`.

## Requirements

- Debian or a derivative, with systemd and `iproute2`. Derivatives such as Ubuntu should work, but are less tested.
- nginx or Apache, installed and running, and a free TCP port for HTTPS.
- An SSH alias on your own computer that Claude can use to reach the server.

## Build

You need [Go](https://go.dev/dl/) 1.27.4 or later, on any system. The result is a single static binary.

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags '-s -w' -o build/pastemortem .
```

Use `GOARCH=arm64` for 64-bit ARM, or `GOARCH=arm GOARM=7` for 32-bit Raspberry Pi OS. In PowerShell, set the variables first:

```powershell
$env:CGO_ENABLED = '0'; $env:GOOS = 'linux'; $env:GOARCH = 'amd64'
go build -trimpath -ldflags '-s -w' -o build/pastemortem .
```

`go test ./...` runs the tests, on Windows as well as Linux.

## Install

Start from [examples/minimal.json](examples/minimal.json), save it as `host.json`, and copy it to the server together with the binary. Then, in that directory on the server:

```bash
chmod +x pastemortem
sudo ./pastemortem install --config host.json --dry-run
sudo ./pastemortem install --config host.json
sudo /opt/pastemortem/pastemortem password
sudo systemctl start pastemortem-collect.service
sudo pastemortem-inventory
```

`--dry-run` prints every file and command. The last command lets you review the observed inventory and accept it as the baseline.

The installer adds its own virtual host on the chosen port, and leaves existing sites alone. It checks the web server's config before reloading it, and undoes its changes if a step or the final health check fails. If Fail2ban and UFW are active, it adds a jail for failed logins and an allow rule for the port. An existing UFW rule for the port is kept.

For TLS, set `tls_cert` and `tls_key`, or `deployment.self_signed` for a one-year certificate that your browser has to trust.

## Configuration

The installed config is `/etc/pastemortem.json`. [examples/full.json](examples/full.json) shows most fields. The web service rereads the file when it changes. Only `hostname`, `port` and `path` need a restart, and a matching change in the virtual host. Keep the file owned by root and readable by the `pastemortem` group.

| Field | Meaning |
| --- | --- |
| `hostname`, `port`, `path` | Where the page is served. Default port 443 and path `/status`. |
| `name` | Name in the report. Default: the hostname. |
| `ssh_alias` | The SSH alias Claude connects with. |
| `auto_components` | Detect common services, see below. The installer sets it to `true` unless the config has the field. |
| `components` | Your own list of components, see below. |
| `maintenance_notes` | Extra instructions for this server, one per entry, such as backups to make. Included in the report when there is work to do. |
| `site_checks` | `http` or `https` addresses for Claude to compare before and after the work. `{host}` stands for `hostname`. |
| `public_ports` | `tcp` and `udp` ports to show under public listeners while something listens on them. |
| `inventory_web_root`, `inventory_crontabs` | Defaults: `/var/www`, `/var/spool/cron/crontabs`. |
| `inventory_dynamic_listeners` | User ID to program name, for services that listen on changing ports. |
| `claude_access` | Optional helper that switches Claude's SSH access on and off, see below. |
| `status_api` | Enable the read-only status API. Defaults to `false`. |
| `watch_directory`, `watch_directory_user` | Optional directory whose size to show, and the user to measure it as. |

### Components

| Field | Meaning |
| --- | --- |
| `package` | Debian package. Its version is compared with APT. |
| `unit` | systemd unit. Flagged unless active. |
| `allow_disabled` | Accept that the unit is switched off on purpose (disabled or masked). It is still flagged if it fails, or is enabled but stopped. |
| `container` | Docker container. Its state is shown. Without a `command`, `pattern` is applied to its image name. |
| `file` or `version_glob` or `command` | Where to read the installed version: a file, a file name, or a fixed command run as `user`. |
| `follow_link` | If `file` is a symbolic link to another file in the same directory, read that file. |
| `pattern` | Regular expression whose first group is the version. |
| `repository` | GitHub `owner/name`. The version is compared with its latest release. |
| `commit_branch` | Compare with the latest commit of this branch instead. The installed version must then read `YYYY.M.D+HASH`. |
| `stable_suffix` | Suffix that marks stable releases, such as `-stable`. |

`auto_components` adds well-known services whose package is installed and whose unit is enabled or active, such as nginx, Apache, MySQL, MariaDB, PostgreSQL, PHP-FPM, Docker, Fail2ban, UFW and OpenSSH, plus the kernel and Python. The list is in [detect.go](detect.go). Your own entries take precedence.

For a service that only starts on demand through a socket, name the `.socket` unit.

### The report

- Data that is old or incomplete never counts as healthy. The report then asks for a refresh first. This covers a stale snapshot, package lists older than three days, and failed checks.
- The APT step runs `apt-get update`, simulates, and continues with `apt-get upgrade --with-new-pkgs` if nothing would be removed. It leaves held packages alone. Keep APT instructions out of `maintenance_notes`.
- The collector does not run `apt-get update` itself. The age of the package lists is a hint taken from file times, and APT can report success although downloads failed, so the report tells Claude to look for fetch errors.

### Switching Claude's access on and off

If `claude_access` names a program, the page offers buttons to turn access on for 1, 4, 12 or 24 hours or off, after asking for the password again. The program is yours to provide. It runs as root with one of these arguments:

- `status` prints `Claude access: ON` or `Claude access: OFF`, optionally with `turns off automatically at Thu 2026-01-01 12:00:00 UTC`.
- `on 1h`, `on 4h`, `on 12h`, `on 24h`
- `off`

If it uses a systemd timer named after itself with `-off` appended, such as `ai-access-off.timer`, the inventory does not report that timer as a change.

### Checking status remotely

Set `"status_api": true` in the installed host config and run
`sudo /opt/pastemortem/pastemortem status-token` on the server. Use `--config`
if the install uses a different config path. The command creates or rotates the
token and prints it once. The server stores its SHA-256 hash in the state directory
as a root-owned file readable by the web service group. Run `status-token --remove`
to revoke it immediately. With the API disabled or the token absent, the route returns 404.

Save the token alone in a local file readable only by you, such as
`$HOME/.config/pastemortem/status-token` with mode 0600. This curl command reads
it into the Authorization header via stdin.

```bash
printf 'Authorization: Bearer %s\n' "$(cat "$HOME/.config/pastemortem/status-token")" |
  curl --disable --fail --silent --show-error --max-time 15 --header @- \
    'https://status.example.org:8443/status/api/status'
```

For self-signed TLS, pass the trusted certificate with curl's `--cacert` option.
Use your configured host, port and path. The response is JSON with `version` (1),
`generated` (Unix seconds, or 0 if unavailable), `stale`, `pressing`, and an
`issues` array of `severity`, `kind` and `message`. Each issue has severity
`pressing` or `advisory`. Pressing issues include failed units and services,
a root filesystem at least 95% full, TLS expiry in fewer than 14 days,
unreviewed inventory drift, incomplete collection, and snapshots older than
20 minutes. Security updates are pressing when APT labels a candidate's suite
with a `-security` suffix, including held packages. Routine updates and pending
reboots are advisory.

Paste this into Claude's instructions alongside the curl command for your host.

> When I ask you to check this server, run the supplied GET command once. Keep
> the token private. Report pressing issues first and distinguish advisory issues.
> If the request fails, the response version is unfamiliar, or the snapshot is
> stale, say that current health could not be verified. Ask me before taking any
> other action, including refreshing the dashboard or changing anything on the server.

### Behind a proxy such as Cloudflare

[examples/cloudflare.json](examples/cloudflare.json) takes the visitor's address from the proxy's header, for rate limits and the login log. With `only_from_proxy`, the virtual host refuses connections that do not come from the proxy or the server itself. [The address list](examples/cloudflare-cidrs.txt) is a snapshot, so compare it with the current [IPv4](https://www.cloudflare.com/ips-v4) and [IPv6](https://www.cloudflare.com/ips-v6) lists. The installer writes the addresses into the installed config and the virtual host.

The Fail2ban jail is skipped here, because the firewall only sees the proxy's addresses.

### Deployment fields

These go under `deployment`. Set them before installing. To change one later, uninstall and install again.

| Field | Default |
| --- | --- |
| `web_server` | `auto`. Choose `nginx` or `apache` if both are active. |
| `web_user` | `www-data`, the account the web server's workers use. |
| `user`, `unit_prefix` | `pastemortem` |
| `binary`, `config` | `/opt/pastemortem/pastemortem`, `/etc/pastemortem.json` |
| `state`, `runtime` | `/var/lib/pastemortem`, `/run/pastemortem` |
| `auth_log` | `/var/log/pastemortem-auth.log`. Rotated by a logrotate rule if it is directly in `/var/log`. |
| `self_signed` | `false` |
| `skip_fail2ban`, `skip_ufw` | `false` |
| `proxy` | `client_header`, `trusted_cidrs`, `trusted_cidrs_file`, `only_from_proxy` |

## Upgrade, roll back, uninstall

Copy the new binary to the server and run it there. Leave out `--dry-run` to apply the change.

```bash
sudo ./pastemortem upgrade --config /etc/pastemortem.json --dry-run
sudo /opt/pastemortem/pastemortem rollback --config /etc/pastemortem.json --dry-run
sudo /opt/pastemortem/pastemortem uninstall --config /etc/pastemortem.json --dry-run
```

An upgrade replaces the program and its stylesheet and script. It keeps the config, units, virtual host, password and inventory, and signs you out. A rollback goes back one release.

To enable the status API on an upgraded installation, update the existing virtual
host using the current [nginx template](installer-nginx.conf) or
[Apache template](installer-apache.conf). Substitute the values already in your
vhost. For nginx, add the API log format, extend the raw URI check and add the
exact API location with the existing rate-limit zones. For Apache, extend the raw
request check to pass the exact API route through the existing dashboard proxy
rule. Extend the normalized client header and body limit to the API and apply
the Authorization and logging directives. Keep any custom access log formats free of
Authorization headers. If the install has a Fail2ban jail, update its filter
with the `jailFilter` definition in [install_render.go](install_render.go).
Check the web server and Fail2ban configurations, then reload the services
whose configuration changed before enabling the API.

An uninstall also removes the installed config, so copy it first if you want to keep it. The account, state, login log and generated certificate stay.

Installs from before the project had this name use `/etc/dashboard-go.json`, `/opt/dashboard` and units named `dashboard-*`. They keep those names when upgraded. The oldest of them, without an install record, need `--legacy`.

## Security

- The page is served through a Unix socket by an unprivileged, sandboxed process. The root collector and the root action worker only accept fixed requests from it.
- Passwords are stored with bcrypt. Sessions end after 30 minutes without activity, after eight hours, and when the service restarts or the password changes.
- The virtual host allows two requests per second per address, with a burst of eight.
- Set or change the password with `sudo /opt/pastemortem/pastemortem password`.

## Licence

[AGPL-3.0](LICENSE), copyright 2026 robot3498712. If you run a changed version for others, you have to offer them its source. The page links to the source in its footer: point `sourceURL` in [layout.go](layout.go) to your version.

# Install

Requirements: FreeBSD 15, ZFS (extended attributes required), a reverse proxy for TLS, the clock kept on time
(`sysrc ntpd_enable=YES`: two-step verification codes allow 30 s of drift). Commands run as root.
Single sign-on is optional and per tenant: see [Single sign-on](#single-sign-on-oidc) below.

Three steps: the program **in the jail**, the datasets **on the host**, then the setup **in the jail** again.
The datasets are mounted under the jail's root (`J`, e.g. `/usr/local/bastille/jails/beastbox/root`): each user's
dataset then appears in the jail with no extra mount.

```sh
# 1. In the jail: the account and the program (built binary from the release page, FreeBSD 15 amd64)
pw useradd beastbox -d /nonexistent -s /usr/sbin/nologin
sha256sum -c beastbox-X.Y.Z-freebsd15-amd64.tar.xz.sha256 && tar -xf beastbox-X.Y.Z-freebsd15-amd64.tar.xz
cd beastbox-X.Y.Z-freebsd15-amd64 && install -m 0555 beastbox /usr/local/bin/ && install -m 0555 rc.d/beastbox /usr/local/etc/rc.d/
# Or from the sources: cargo build --release --locked, then target/release/beastbox and rc/beastbox

# 2. On the host: one dataset per tenant, one child per user (quota = their space)
J=/usr/local/bastille/jails/beastbox/root
zfs create -o mountpoint=none -o canmount=off -o xattr=sa -o compression=lz4 -o atime=off -o exec=off -o setuid=off zroot/beastbox
zfs create -o mountpoint=$J/mnt/data/beastbox-alpha zroot/beastbox/alpha
zfs create -o quota=50G zroot/beastbox/alpha/alice

# 3. In the jail: owner (the beastbox account exists here), configuration, first user, start
chown -R beastbox:beastbox /mnt/data/beastbox-alpha && chmod 0700 /mnt/data/beastbox-alpha /mnt/data/beastbox-alpha/alice
install -m 0640 -g beastbox beastbox.example.toml /usr/local/etc/beastbox.toml   # adapt it (commented)
su -m beastbox -c 'beastbox check-config'
su -m beastbox -c 'beastbox user add --tenant alpha alice --admin'               # prints alice's activation link (24 h, once)
su -m beastbox -c 'beastbox rescan --tenant alpha --user alice'                  # gives the new space's root its identity
sysrc beastbox_enable=YES && service beastbox start                              # log: /var/log/beastbox/
```

## Metrics

Add `[metrics]` before the first `[[tenant]]` in the configuration, then restart Beastbox. The default scrape URL is
`http://127.0.0.1:9095/metrics`. For an off-jail collector, set `listen` to the jail's private address and port, set
`allowed_peers` to the collector IPs, and restrict that port to those IPs with pf. Keep it outside the public reverse proxy.

Add a scrape job to Prometheus or to VictoriaMetrics' Prometheus scrape configuration:

```yaml
scrape_configs:
  - job_name: beastbox
    static_configs:
      - targets: ["127.0.0.1:9095"]
```

- `beastbox_http_requests_total` and `beastbox_http_request_duration_seconds` count public responses and measure time
  until the handler returns the headers. Use the histogram for latency percentiles.
- `beastbox_http_requests_in_flight` counts public requests awaiting response headers.
- `beastbox_app_auth_refusals_total` counts rejected app credentials presented over HTTP.
- `beastbox_connection_refusals_total` counts TCP peer allowlist refusals, `max_connections` limits and header read timeouts.
- `beastbox_operation_refusals_total` counts write policy refusals, HTTP 507 responses and selected concurrency limits.
- `beastbox_index_entries` and `beastbox_index_users_loaded` report entries and users currently loaded in in-memory search indexes.
- `beastbox_storage_used_bytes` and `beastbox_storage_min_available_bytes` report aggregate dataset usage and minimum free space across tenant roots (`fstatfs`).
- `beastbox_process_*` reports uptime, CPU time and peak resident memory for the Beastbox process.

## ZFS snapshot versions
Beastbox never creates, mounts or destroys snapshots: schedule them on the host (for example with `zfs snapshot` from
cron), then enable the feature per tenant in `/usr/local/etc/beastbox.toml`:

```toml
[[tenant]]
name = "alpha"
hosts = ["files.alpha.example"]
data_root = "/mnt/data/beastbox-alpha"
snapshots = true
```

The unprivileged daemon must be able to read `.zfs/snapshot/<name>` inside the jail. On the host, add these permissions
to the jail configuration (for Bastille, `/usr/local/bastille/jails/beastbox/jail.conf`), then restart the jail:

```sh
enforce_statfs = 1;
allow.mount;
allow.mount.zfs;
zfs.mount_snapshot = 1;
```

`securelevel = 2` can stay. On a hardened jail without `allow.mount.zfs`, pre-traverse each new snapshot from the host
(`ls /mnt/data/beastbox-alpha/alice/.zfs/snapshot/<name> >/dev/null`); `backup.md` gives the rotation and unmount details.

Snapshot names are 1–128 ASCII characters from `[A-Za-z0-9_.:-]`, never starting with `.`; keep them chronological
(e.g. `daily-2026-12-28`, `hourly-2026-12-28T10`), since the web interface keeps the newest 64 per item by name. Restores
write into the live dataset (replace moves the current file to the trash first) and folder restores are copies, so keep
enough free quota/space.

## Reverse proxy (nginx)
Size `worker_rlimit_nofile` and `worker_connections` to at least `2 × max_connections + margin` (each proxied request
uses two descriptors, client + upstream; for the default `max_connections = 256`, use e.g. `worker_rlimit_nofile 2048;`
and `worker_connections 1024;`) and cap concurrent connections per client IP with `limit_conn`.

```nginx
# In nginx.conf (main / events / http):
# worker_rlimit_nofile 2048;
# events { worker_connections 1024; }
limit_conn_zone $binary_remote_addr zone=bb_conn:10m;

upstream beastbox {
    server 127.0.0.1:8080;
    keepalive 8;
    keepalive_timeout 10s;                        # strictly below Beastbox's 20 s HEADER_TIMEOUT
}

server {
    # TLS, server_name, logs, HSTS …
    keepalive_timeout 65s;                        # keep client sessions warm across 2FA & 30 s polls
    client_header_timeout 15s;                    # cut slowloris before headers complete
    client_body_timeout 60s;                      # aligned with Beastbox's 60 s BODY_IDLE
    send_timeout 60s;
    limit_conn bb_conn 32;                        # cap concurrent connections per client IP
    limit_conn_status 429;

    # WebDAV GET serves files as application/octet-stream (never compressed);
    # compress UI assets, PROPFIND XML and OCS JSON.
    gzip on;
    gzip_types text/css text/javascript application/javascript image/svg+xml application/xml application/json;
    gzip_min_length 1024;
    gzip_proxied any;
    gzip_vary on;

    location / {
        proxy_pass http://beastbox;
        proxy_http_version 1.1;
        proxy_redirect off;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Real-IP $remote_addr;  # overwrites the client's value
        proxy_set_header X-Forwarded-Host "";
        proxy_request_buffering off;
        proxy_buffering off;
        client_max_body_size 0;
        client_body_buffer_size 256k;             # matches Beastbox's 256 KiB write batch
        proxy_connect_timeout 5s;
        proxy_send_timeout 120s;
        proxy_read_timeout 6000s;                 # large chunked-upload MOVE assembly
    }
}
```
Behind an SSO, exempt: `/status.php`, `/index.php/204`, `/index.php/login/v2`, `/index.php/core/preview`, `/remote.php/`, `/ocs/`, `/s/`.

## Single sign-on (OIDC)

One provider per tenant, in the tenant's block. Nothing to install on the host: the back channel goes through the
Casper `system.net` service of the base system (`libcasper`, a forked child of the process), limited at startup to
the configured destinations; `serve` refuses to start when that channel cannot be opened or verified (ADR-6 in
`docs/dev/DEPS.md`).

```toml
[[tenant]]
name = "alpha"
hosts = ["files.alpha.example", "*.alpha.example"]
data_root = "/mnt/data/beastbox-alpha"

[tenant.oidc]
issuer = "https://auth.example/application/o/beastbox/"   # byte for byte, trailing slash included
client_id = "beastbox-alpha"
client_secret_file = "/etc/beastbox-alpha-oidc.secret"    # read once at startup, never printed
second_factor = "beastbox"        # or "provider": who holds the account's second factor
public_base_url = "https://files.alpha.example:8443"      # only when TLS does not end on 443
# password_login = false          # the Beastbox password form is gone by default: the provider is the way in
# ca_file, connect_addr, backchannel_hosts, required_amr: see beastbox.example.toml
```

Provider side: a **confidential** client, authorization code + PKCE (S256), `client_secret_basic`, scopes
`openid`, redirect URI `<public_base_url or https://<first exact host of the tenant>>/login/oidc/callback`.
Beastbox reads the `id_token` only, and trusts TLS (no JWT signature check): point `ca_file` at the bundle that
covers the provider.

- **Second factor.** `second_factor = "beastbox"` (default): the provider authenticates, then Beastbox asks the
  account's own TOTP if it has one. `"provider"`: the provider does both and Beastbox checks `required_amr`
  (default `["mfa"]`); empty `required_amr` means the provider's policy is trusted, warned at startup.
- **Who signs in.** An account is bound to a provider identity **by the administrator only**:
  `beastbox user add --tenant alpha bob --oidc` (no password), then
  `beastbox user oidc-link --tenant alpha bob --subject <sub the provider gives for that account>`. Linking clears
  the account's password and ends its sessions; `beastbox user passwd` undoes it (identity removed, sessions ended,
  an activation link to choose a password).
- **One door.** On a tenant with a provider the web sign-in form is **gone** and `POST /login` is refused: the
  provider is the only way in, then the account's TOTP when Beastbox holds it. `password_login = true` keeps the
  local form for a break-glass account — and leaves a second, weaker door open. `beastbox user passwd` on such a
  tenant therefore opens nothing by itself.
- **When it does not work.** `issuer` must match the provider's `iss` byte for byte (a trailing slash or a path
  counts); the jail must reach `https://<issuer host>` (system DNS, or `connect_addr` for split DNS); the
  redirect URI registered at the provider must be exactly the one above; the log says which check refused
  (`oidc callback refused: …`), and every refusal counts in the login's rate limit.

## Commands
```sh
beastbox user add --tenant T NAME [--admin]   # first, on the host: its dataset under the tenant's; no password: prints an
                                               # activation link (single use, 24 h) where the person chooses one and, if
                                               # the tenant requires it, binds a phone; then `rescan --user NAME`
                                               # --admin: recorded and shown on the Account page only, no extra
                                               # permission anywhere (kept for a future need); all administration is this CLI
beastbox user list --tenant T                  # name, role, active|disabled, 2fa|-
beastbox user disable --tenant T NAME          # no sign-in, sessions ended, devices and links blocked; files kept
beastbox user enable --tenant T NAME           # devices and links answer again
beastbox user 2fa-reset --tenant T NAME        # lost phone and recovery codes: two-step verification removed, sessions ended;
                                               # on a `required` tenant, an activation link (with the account's password)
beastbox user passwd --tenant T NAME           # password removed, sessions ended, an activation link to choose a new one
beastbox user add --tenant T NAME --oidc       # dataset first; no password: signs in through the provider only
beastbox user oidc-link --tenant T NAME --subject S   # binds the provider identity S (its `sub`) to that account
beastbox verify --tenant T [--user U]         # read-only; exit code 1 if there are discrepancies
beastbox rescan --tenant T [--user U] [--readers N]   # after a change made outside Beastbox (N: files read at once)
beastbox manifest --tenant T [--user U]       # before every backup (see backup.md)
beastbox restore --tenant T --user U --from DIR --path P [--to Q]   # past version, never overwrites (backup.md)
beastbox -h | -V                               # help (every command) | version
```
Useful settings: `read_only = true` (maintenance), `trash_days`, `share_history_days`, `min_free_bytes`; drop links:
`drop_max_file_bytes` (1 GiB), `drop_max_total_bytes` (10 GiB) and `drop_max_files` (500) per link.

![Beastbox — file storage for FreeBSD](docs/images/beast-box-files.jpeg)

# Beastbox

Self-hosted file server for **FreeBSD**, compatible with the official **Nextcloud** clients, with a web interface and share
links. Built for a family or a small association that wants its files at home, on ZFS, without running a PHP stack.

Security and testing are at the heart of the project, but Beastbox is still relatively new: it has not been audited by
an independent security firm, and breaking changes may still occur before 1.0 (check the [release notes](CHANGELOG.md)
before upgrading).

**[Test report](https://oxyaxion.github.io/beastbox/)** of the latest release: tests, coverage, fuzzing, mutation testing, security
rules.

**[Releases](https://github.com/Oxyaxion/beastbox/releases)**: FreeBSD 15 amd64 builds with their SHA-256, and the
release notes.

## What it does
- **Sync with the official Nextcloud clients** — tested for real: desktop client on **Linux** and **Windows**, **Android**
  app, `rclone`. Two-way sync, large files uploaded in chunks, search, favorites, tags, share links. iOS not tested.
- **Fast, lightweight web interface** — browse, upload, rename, move, search, manage favorites, tags, trash and share
  links, and view or edit `.txt` and `.md` files directly in the browser; server-rendered, framework-free (~105 KB of JS
  and CSS, ~28 KB compressed).
- **Browse ZFS snapshots & restore versions** — per-tenant opt-in: users can browse read-only ZFS snapshots directly from
  the web interface to download or restore past versions of a file or folder (as a dated copy, by replacing a file while
  moving the current one to the trash, or as a folder ZIP). On the backend, administrators can also easily restore one or
  more files or folders from snapshots or backups.
- **Multi-tenant, multi-user** — host several isolated domains on the same server, each with its own users, ZFS datasets
  and quotas.
- **2FA and OIDC** — built-in TOTP two-factor authentication with recovery codes (optional or required per tenant), and
  OpenID Connect (OIDC) SSO with per-device app passwords for sync clients.
- **Optional MCP tools** — authenticated agents can search, read and modify files through `/mcp`, disabled by default per
  tenant.

## Strengths
- **Your files stay files** — one ZFS dataset per user (quota = their space); identity, tags and favorites live in extended
  attributes, not in a database. Just back up the datasets with ZFS snapshots, `restic`, or any standard filesystem backup
  tool.
- **No silent loss** — atomic writes (tested with a real `kill -9`), every delete goes through the trash, a conflicting
  write is refused rather than overwritten; backup and total loss tested for real.
- **Security** — tenants isolated on every SQL query and every route, no access outside the dataset (the kernel refuses `..`
  and links), strict CSP, CSRF, argon2id, per-device app passwords, rate limiting, fuzzed parsers, never root.
- **Several isolated tenants** — one server hosts several domains (a family or an association each), each with its own
  users, data and settings, kept apart by design and by automated tests. **Caution: not yet validated by hands-on human
  testing.**
- **Sandboxed by Capsicum** — once its folders, database and socket are open, the server enters FreeBSD's capability mode:
  the kernel then refuses it any new path, outgoing connection or process. A flaw in the code stays inside what was
  already open: no other file of the machine, no shell; the identity provider is reached only through a Casper channel
  limited to the configured hosts.
- **Fast, minimal footprint** — a single Rust binary with embedded SQLite, low memory usage and nothing alongside (no PHP,
  no external database, no cache).
- **FreeBSD native** — jails, `rc.d`, `pf`, no portability layer; `unsafe` forbidden outside the filesystem module;
  dependencies justified one by one.
- **Tested paranoidly** — unit, end-to-end, property, fuzz and mutation testing on every release, published in the
  [test report](https://oxyaxion.github.io/beastbox/).

## Documentation
- **Use**: [install](docs/admin/installation.md) · [MCP](docs/admin/mcp.md) · [upgrade](docs/admin/upgrade.md) ·
  [back up and restore](docs/admin/backup.md) · [release notes](CHANGELOG.md) · [test report](https://oxyaxion.github.io/beastbox/)
- **Develop**: [specification](docs/dev/beastbox-plan.md) · [testing](docs/dev/TESTING.md) ·
  [attack surface](docs/dev/SURFACE.md) · [validation](docs/dev/VALIDATION.md) · [observed clients](docs/dev/CLIENTS.md) ·
  [dependencies](docs/dev/DEPS.md)

## Develop
```sh
cargo test
cargo clippy --all-targets -- -D warnings
cargo +nightly fuzz run <target>             # http, propfind, proppatch, search, headers, query, manifest, thumb, restore, oidc_url, oidc_provider, notes, mcp
cargo build --release --locked
```
Testing policy, local CI and release: `docs/dev/TESTING.md`. Working rules: `AGENTS.md`.

## License
[GNU Affero General Public License](LICENSE), version 3 or (at your option) any later version (`AGPL-3.0-or-later`).
Running a modified Beastbox as a network service means offering its users the modified source.

## Acknowledgements
This software is based in part on the work of the Independent JPEG Group (through `jpeg-encoder`, client thumbnails).

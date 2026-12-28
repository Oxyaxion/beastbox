![Beastbox — file storage for FreeBSD](docs/images/beast-box-files.jpeg)

# Beastbox

Self-hosted file server for **FreeBSD**, compatible with the official **Nextcloud** clients, with a web interface and share
links. Built for a family or a small association that wants its files at home, on ZFS, without running a PHP stack.

Security and testing are at the heart of the project, but Beastbox is new and has not been audited by an independent
security firm.

**[Test report](https://oxyaxion.github.io/beastbox/)** of the latest release: tests, coverage, fuzzing, mutation testing, security
rules.

**[Releases](https://github.com/Oxyaxion/beastbox/releases)**: FreeBSD 15 amd64 builds with their SHA-256, and the
release notes.

## What it does
- **Sync with the official clients** — tested for real: desktop client on **Linux** and **Windows**, **Android** app,
  `rclone`. Two-way sync, large files uploaded in chunks, search, favorites, tags, share links. iOS not tested.
- **Web interface** — browse, upload, search, trash, share links; server-rendered, framework-free (~105 KB of JS and CSS,
  ~28 KB compressed).
- **Restore past versions** — per-tenant opt-in: browse read-only ZFS snapshots in the web interface and restore a past
  file or folder as a dated copy, replace a file (the current one goes to the trash), or download a folder as a ZIP.
- **Multi-tenant** — one domain per tenant, several families or associations on the same server.
- **Optional MCP tools** — authenticated agents can search, read and modify files through `/mcp`, disabled by default per tenant.

## Strengths
- **Your files stay files** — one ZFS dataset per user (quota = their space); identity, tags and favorites live in extended
  attributes, not in a database. Backed up with snapshots and restic.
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
- **Small and fast** — a single Rust binary with embedded SQLite, nothing alongside (no PHP, no external database, no cache).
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

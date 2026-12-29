# ZFS Snapshot File Versions Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add read-only ZFS snapshot file version browsing, download, and restore (replace or copy) to Beastbox's web file view (`/web/view/{*path}`), opt-in per tenant via `snapshots = true`.

**Architecture:** Harden `SafePath` by adding `".zfs"` to `fs::RESERVED`, add a dedicated Capsicum-safe `src/fs/snapshots.rs` module for listing/opening/restoring snapshot files via `openat` + `O_RESOLVE_BENEATH`, wire `snapshots: bool` through `TenantConfig` / `TenantCtx`, and expose two session-only web endpoints (`GET /web/version/{snapshot}/{*path}` and `POST /web/version/restore`) plus a native HTML `popover` in `templates/view.html`.

**Tech Stack:** Rust 2024 (FreeBSD 15.1, ZFS, Capsicum), Axum, Askama, zero new crates, zero new JavaScript, zero SQLite migrations.

**Spec:** `docs/superpowers/specs/2026-12-28-zfs-snapshot-versions-design.md`

## Owner addendum — directories and issue #1

Issue: https://github.com/Oxyaxion/beastbox/issues/1

The owner extended the original file-only scope after review:
- Directories list versions, download as ZIP through the existing bounded ZIP streamer, and restore **as a copy only** through `restore_from`; directory `replace` is refused.
- Directory copy displays a generic size/free-space warning and requires `confirm=1` in both the HTML form and the server. No recursive size calculation is performed to render the popover.
- Live and snapshot types must match; deleted live files/directories remain out of scope.
- Add FS and E2E directory tests, audit the confirmation HTML, extend the real ZFS + Capsicum test to directories, and update SURFACE/admin docs. Link the eventual PR with `Refs #1` and add its URL to the issue.

This addendum overrides the original folder-level non-goal and the corresponding steps above.

## Global Constraints

- Zero new crates in `Cargo.toml` / `Cargo.lock`.
- `unsafe` is allowed only in `src/fs/`; clippy denies `unwrap`, `expect`, `panic`, and indexing (`cargo clippy --all-targets -- -D warnings`).
- Strict CSP (zero inline script/style/handler, zero new JS); any visible template/CSS change requires showing the owner a real rendered preview before committing/deploying.
- Every new route must be registered in `src/http.rs::ROUTES`, tested in `unreadable_home`, audited in `src/web/audit.rs`, and documented in `docs/dev/SURFACE.md`.
- Coverage floors in `scripts/check.sh` must be maintained, with a new floor `"fs/snapshots.rs": 92`.
- Test fixtures use reserved names only (`alpha`/`beta`, `*.example`/`*.test`).

## Review Focus

1. **Unmounted / `EPERM` snapshots in a jailed environment**: If 1 of 10 snapshots under `.zfs/snapshot/` returns `EPERM` or `EACCES` (not yet mounted by the host), `list_versions` must skip that snapshot and still return the readable ones — never fail the whole `/web/view/` page with `403`/`500`.
2. **Symlink or directory at the same path inside a snapshot**: If a snapshot has a directory or symlink where the live tree now has a regular file, `list_versions` must skip it and `open_snapshot_file` / `restore_snapshot_file` must refuse it (never follow a symlink or panic).
3. **Snapshot name traversal & boundary abuse**: Hostile snapshot names (`.`, `..`, `a/b`, `.hidden`, empty, 129+ chars, NUL/control chars, percent-encoded `%2e%2e`) must be rejected by `valid_snapshot_name` and return `400`/`404` on both `GET /web/version/…` and `POST /web/version/restore`.
4. **Restore copy collision & replace xattr preservation**: Restoring as copy when `doc (daily-2026-12-27).txt` already exists must pick `doc (daily-2026-12-27 2).txt` without overwriting the existing file; restoring as replace must preserve the live file's `fileid`, tags, and favorite while renewing ancestor ETags and refreshing the index.
5. **Tenant opt-in, CSRF, read-only server, and cross-user/cross-tenant isolation**: When `snapshots = false`, both endpoints return `404` and `/web/view/` renders no versions popover; when `snapshots = true`, missing CSRF returns `403`, server `read_only` / low space returns `503` without writing, app tokens (Basic/Bearer) are refused, and user B / tenant beta cannot read or restore user A / tenant alpha's snapshots.

---

### Task 1: Reserve `.zfs` in `fs` and add `TenantConfig::snapshots` / `TenantCtx::snapshots_enabled`

**Files:**
- Modify: `src/fs/mod.rs` (`RESERVED`)
- Modify: `src/fs/safepath.rs` (unit test)
- Modify: `src/config.rs` (`TenantConfig::snapshots`)
- Modify: `src/tenant/mod.rs` (`TenantCtx::snapshots_enabled`)
- Modify: `beastbox.example.toml`

**Interfaces:**
- Produces:
  - `".zfs"` in `crate::fs::RESERVED`
  - `TenantConfig.snapshots: bool` (default `false`)
  - `TenantCtx::snapshots_enabled(&self) -> bool`

- [ ] **Step 1: Write failing tests**
  - In `src/fs/safepath.rs::tests::rejects_hostile_paths`: add `".zfs"` and `".zfs/snapshot/daily-1"` to the rejected list.
  - In `src/config.rs` tests: assert `snapshots` defaults to `false` and parses `snapshots = true` (same pattern as `mcp`).
- [ ] **Step 2: Run targeted tests in VM**
  Run: `scripts/vm.sh ssh 'cd ~/beastbox && . ~/.cargo/env && cargo test safepath::tests::rejects_hostile_paths config::tests'`
  Expected: FAIL (`.zfs` accepted / missing `snapshots` field).
- [ ] **Step 3: Implement**
  - Add `".zfs"` to `pub const RESERVED: [&str; 5]` in `src/fs/mod.rs`.
  - Add `#[serde(default)] pub snapshots: bool` to `TenantConfig` in `src/config.rs` and wire `snapshots: bool` into `TenantCtx` (`pub fn snapshots_enabled(&self) -> bool`) in `src/tenant/mod.rs` (default `false` in test helpers).
  - Document `# snapshots = false` in `beastbox.example.toml`.
- [ ] **Step 4: Run targeted tests + `clippy`**
  Run: `scripts/vm.sh ssh 'cd ~/beastbox && . ~/.cargo/env && cargo clippy --all-targets -- -D warnings && cargo test safepath config tenant'`
  Expected: PASS.
- [ ] **Step 5: Commit**
  ```bash
  git add src/fs/mod.rs src/fs/safepath.rs src/config.rs src/tenant/mod.rs beastbox.example.toml
  git commit -m "feat(fs,config): reserve .zfs in SafePath and add per-tenant snapshots toggle"
  ```

---

### Task 2: Capsicum-safe snapshot module (`src/fs/snapshots.rs`)

**Files:**
- Create: `src/fs/snapshots.rs`
- Modify: `src/fs/mod.rs` (`mod snapshots; pub use snapshots::{SNAPSHOT_MAX, SnapshotVersion, valid_snapshot_name};`)
- Modify: `scripts/check.sh` (add `"fs/snapshots.rs": 92` to `FLOORS`)

**Interfaces:**
- Consumes: `Root::openat_beneath`, `Root::writer`, `AtomicWriter::write`/`commit`, `Meta`, `SafePath`, `openat`, `meta_of`.
- Produces:
  - `pub const SNAPSHOT_MAX: usize = 64;`
  - `pub struct SnapshotVersion { pub snapshot: String, pub size: u64, pub mtime: SystemTime }`
  - `pub fn valid_snapshot_name(s: &str) -> bool` (1..=128 ASCII `[A-Za-z0-9_.:-]`, not starting with `.`)
  - `pub fn Root::list_versions(&self, path: &SafePath, current: &Meta) -> io::Result<Vec<SnapshotVersion>>`
  - `pub fn Root::open_snapshot_file(&self, snapshot: &str, path: &SafePath) -> io::Result<(File, Meta)>`
  - `pub fn Root::restore_snapshot_file(&self, snapshot: &str, path: &SafePath, as_copy: bool) -> io::Result<SafePath>`

- [ ] **Step 1: Write failing unit + property tests in `src/fs/snapshots.rs`**
  - `valid_snapshot_name` boundary tests (empty, 1 char, 128 chars, 129 chars, `.`, `..`, `.hidden`, `a/b`, `a\0b`, `daily-2026-12-28`, `pre-0.16.0:a_b`).
  - `proptest` verifying `valid_snapshot_name` never accepts `/`, `\`, `\0`, leading `.`, control chars, or > 128 bytes.
  - `list_versions` on a tempdir with `.zfs/snapshot/{daily-1,daily-2,daily-3}`:
    - Returns `Ok(vec![])` when `.zfs` is absent.
    - Deduplicates versions with identical `(size, mtime)` and excludes versions identical to `current`.
    - Skips snapshots where `path` is missing, is a directory, is a symlink, or where the snapshot dir is `chmod 000` (`EACCES`/`EPERM`).
    - Caps inspection at `SNAPSHOT_MAX` (test with 70 snapshot dirs).
  - `open_snapshot_file`: reads old version, refuses invalid snapshot name (`InvalidInput`), missing file (`NotFound`), directory (`IsADirectory`), and symlink (`ELOOP`/refused).
  - `restore_snapshot_file`:
    - `as_copy = false` (replace): replaces content, preserves `fileid`, tags, and favorite xattrs on the live file.
    - `as_copy = true` (copy): creates `stem (daily-1).ext`, does not modify live file; when `stem (daily-1).ext` already exists, creates `stem (daily-1 2).ext` without overwriting.
- [ ] **Step 2: Run `fs::snapshots::` tests in VM**
  Run: `scripts/vm.sh ssh 'cd ~/beastbox && . ~/.cargo/env && cargo test fs::snapshots'`
  Expected: FAIL (module not yet implemented).
- [ ] **Step 3: Implement `src/fs/snapshots.rs` and wire exports in `src/fs/mod.rs`**
  - Open `.zfs/snapshot` via `openat(self.fd.as_fd(), ".zfs/snapshot", libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_RESOLVE_BENEATH, 0)` (note: `.zfs` is a synthetic ZFS dir, open `.zfs` then `snapshot` or `.zfs/snapshot` with `O_RESOLVE_BENEATH` as verified on FreeBSD 15.1).
  - Read directory entries up to `SNAPSHOT_MAX` valid names, sort reverse-lexicographically so newest `daily-YYYY-MM-DD` wins on dedup; sort final result by `mtime` descending (tie-break by snapshot name descending).
  - In `restore_snapshot_file`: stream in 256 KiB buffer into `Root::writer` + `AtomicWriter::commit(None, None, ...)` (replace: `|_| true`; copy: `|old| old.is_none()` with sibling suffix helper up to 100 attempts).
  - Add `"fs/snapshots.rs": 92` to `FLOORS` in `scripts/check.sh`.
- [ ] **Step 4: Run `fs::snapshots` tests + real ZFS Capsicum test + `clippy`**
  - Add a real ZFS + Capsicum test in `tests/cli.rs` (creating a snapshot on the CI ZFS dataset, verifying `list_versions` and `open_snapshot_file` work after `cap_rights_limit` + `cap_enter()`).
  Run: `scripts/vm.sh ssh 'cd ~/beastbox && . ~/.cargo/env && cargo clippy --all-targets -- -D warnings && cargo test fs::snapshots'`
  Expected: PASS.
- [ ] **Step 5: Commit**
  ```bash
  git add src/fs/snapshots.rs src/fs/mod.rs scripts/check.sh tests/cli.rs
  git commit -m "feat(fs): add Capsicum-safe ZFS snapshot version listing, read and restore"
  ```

---

### Task 3: Web endpoints (`GET /web/version/{snapshot}/{*path}` and `POST /web/version/restore`)

**Files:**
- Modify: `src/web/mod.rs` (routes + handlers `version_download`, `version_restore`, `ViewPage.versions` / `ViewPage.snapshots_enabled`)
- Modify: `src/http.rs` (`ROUTES` table + `unreadable_home` test)

**Interfaces:**
- Consumes: `TenantCtx::snapshots_enabled`, `Root::list_versions`, `Root::open_snapshot_file`, `Root::restore_snapshot_file`, `dav::write::writable_tenant`, `dav::write::journaled`, `App.heavy_io`.
- Produces:
  - `GET /web/version/{snapshot}/{*path}` (session auth, attachment download)
  - `POST /web/version/restore` (session auth, CSRF, `snapshot`, `path`, `mode` = `"copy"` | `"replace"`)
  - `ViewPage.snapshots_enabled: bool` and `ViewPage.versions: Vec<VersionRow>` (`snapshot`, `date`, `size`, `download`)

- [ ] **Step 1: Write failing E2E router tests in `src/web/tests.rs`**
  - `snapshots = false`: `/web/view/doc.txt` has no `#fiche-versions`; `GET /web/version/daily-1/doc.txt` -> `404`; `POST /web/version/restore` -> `404`.
  - `snapshots = true`:
    - `/web/view/doc.txt` lists distinct snapshot versions (deduplicated, excluding current).
    - `GET /web/version/daily-1/doc.txt` -> `200`, `Content-Disposition: attachment`, body equals old version.
    - Hostile snapshot name (`..`, `.hidden`, `bad/name`) -> `400`/`404`.
    - `POST /web/version/restore` with `mode=copy` -> `303` to `/web/view/doc%20%28daily-1%29.txt`, live `doc.txt` unchanged, new copy exists and appears in search index, ETag of parent folder changed.
    - `POST /web/version/restore` with `mode=replace` -> `303` to `/web/view/doc.txt`, live `doc.txt` has old content, `fileid` + tags + favorite preserved, parent ETag renewed.
    - Refusals: missing/bad CSRF (`403`), invalid `mode` (`400`), server `read_only` (`503` without modifying disk), unauthenticated (`303` to login), Basic/Bearer app-token rejected, cross-user (bob cannot read/restore alice's snapshot -> `404`), cross-tenant (beta cannot read/restore alpha's snapshot -> `404`).
- [ ] **Step 2: Run targeted `web::tests::` in VM**
  Run: `scripts/vm.sh ssh 'cd ~/beastbox && . ~/.cargo/env && cargo test web::tests::snapshot_versions'`
  Expected: FAIL.
- [ ] **Step 3: Implement handlers and route registration**
  - Register `GET /web/version/{snapshot}/{*path}` and `POST /web/version/restore` in `src/web/mod.rs` and `src/http.rs::ROUTES`.
  - In `view_at`: when `t.snapshots_enabled() && m.is_file`, call `root.list_versions(p, &m)` inside the existing `blocking` block and populate `ViewPage.versions`.
  - In `version_download`: check `t.snapshots_enabled()` (`404`), `need`, `valid_snapshot_name` (`400`), `safe`, stream via `open_snapshot_file` in 256 KiB chunks with `Content-Disposition: attachment` and `X-Content-Type-Options: nosniff`.
  - In `version_restore`: check `t.snapshots_enabled()` (`404`), `need`, `csrf_ok`, `writable_tenant` (`503`), validate `snapshot`, `path`, `mode`, acquire `app.heavy_io` permit (`503` on timeout), run `dav::write::journaled` with `root.restore_snapshot_file`, redirect `303` to `/web/view/<restored>`.
- [ ] **Step 4: Run `web::tests` + `http::tests` + `clippy`**
  Run: `scripts/vm.sh ssh 'cd ~/beastbox && . ~/.cargo/env && cargo clippy --all-targets -- -D warnings && cargo test web::tests::snapshot_versions http::tests'`
  Expected: PASS.
- [ ] **Step 5: Commit**
  ```bash
  git add src/web/mod.rs src/http.rs src/web/tests.rs
  git commit -m "feat(web): add ZFS snapshot version download and restore endpoints"
  ```

---

### Task 4: Web UI popover (`templates/view.html`), i18n, CSS, audit & owner preview

**Files:**
- Modify: `templates/view.html`
- Modify: `static/app.css` (minimal styling for the versions list inside `.fenetre`, only if existing styles don't already cover it)
- Modify: `src/i18n.rs` (EN + FR strings)
- Modify: `src/web/audit.rs` (audit `/web/view/…` with `snapshots = true` and populated versions)

**Interfaces:**
- Consumes: `ViewPage.snapshots_enabled`, `ViewPage.versions`.

- [ ] **Step 1: Add EN/FR strings in `src/i18n.rs`**
  - `"Versions"`, `"Earlier versions from ZFS snapshots."`, `"No earlier version available."`, `"Restore as copy"`, `"Replace current"`, `"Snapshot"`.
- [ ] **Step 2: Update `templates/view.html`**
  - In `.outils` (when `snapshots_enabled && !is_dir`): add `<button type="button" popovertarget="fiche-versions">{{ lang.t("Versions") }}{% if !versions.is_empty() %} ({{ versions.len() }}){% endif %}</button>`.
  - Add `<div id="fiche-versions" popover class="fenetre fenetre-large" aria-labelledby="t-versions">` listing each version's date, size, snapshot name, Download link, and two POST forms (`mode="copy"` and `mode="replace"`). Zero inline script/style/handler.
- [ ] **Step 3: Extend `src/web/audit.rs`** so `/web/view/` with `snapshots = true` and >= 1 snapshot version passes the full CSP/HTML/a11y audit.
- [ ] **Step 4: Render real HTML+CSS preview and show to the owner** (per `CLAUDE.md`, wait for owner approval before committing UI).
- [ ] **Step 5: Run `web::audit` + `web::tests` + `clippy` and commit**
  Run: `scripts/vm.sh ssh 'cd ~/beastbox && . ~/.cargo/env && cargo clippy --all-targets -- -D warnings && cargo test web::audit web::tests::snapshot_versions'`
  ```bash
  git add templates/view.html static/app.css src/i18n.rs src/web/audit.rs
  git commit -m "feat(web): add ZFS snapshot versions popover to file view"
  ```

---

### Task 5: Surface & admin documentation + full verification

**Files:**
- Modify: `docs/dev/SURFACE.md` (document `/web/version/{snapshot}/{*path}`, `/web/version/restore`, `.zfs/snapshot/` read-only access)
- Modify: `docs/admin/backup.md` (add short section on enabling `snapshots = true` in jails: host-side `ls` pre-mount after backup + `umount` before `zfs destroy` rotation, and `refquota` note)

- [ ] **Step 1: Update `docs/dev/SURFACE.md` and `docs/admin/backup.md`**.
- [ ] **Step 2: Run full `scripts/vm.sh ci`** (clippy, all tests, web audit, coverage floors including `fs/snapshots.rs >= 92%`, `cargo deny`).
  Expected: exit 0, all gates green.
- [ ] **Step 3: Commit**
  ```bash
  git add docs/dev/SURFACE.md docs/admin/backup.md
  git commit -m "docs(surface,backup): document ZFS snapshot file versions and jail pre-mount"
  ```

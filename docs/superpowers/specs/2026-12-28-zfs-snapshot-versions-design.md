# ZFS Snapshot File and Directory Versions (Web UI) — Design

**Date:** 2026-12-28
**Status:** Draft updated with the owner's directory-scope decisions (issue #1)

## Goal

Let signed-in web users browse, download, and restore earlier versions of their files and directories directly from existing read-only ZFS snapshots (`<user_dataset>/.zfs/snapshot/<name>/`), with zero new crates, zero SQLite changes, zero new JavaScript, and full Capsicum `O_RESOLVE_BENEATH` compliance.

## Scope

### In scope
- Per-tenant opt-in setting `snapshots = true` (default `false`) in `beastbox.toml`.
- Reserved-name hardening: add `".zfs"` to `fs::RESERVED` so `SafePath` refuses `.zfs` everywhere (WebDAV, web, MCP, search, index).
- Capsicum-safe read-only snapshot inspection and file restore in `src/fs/snapshots.rs`:
  - `list_versions(path, current)`: inspects up to `SNAPSHOT_MAX = 64` snapshots under `.zfs/snapshot/`, silently skips unreadable/unmounted (`EPERM`/`EACCES`/`ENOENT`) snapshots, other types and type mismatches, deduplicates versions with identical `(size, mtime)` (including the current live item), returns distinct versions sorted newest-first. Directory sizes stay zero: listing never walks a tree.
  - `open_snapshot(snapshot)` / `open_snapshot_file(snapshot, path)`: opens a validated snapshot root or regular file read-only with `O_RESOLVE_BENEATH | O_NOFOLLOW`.
  - `restore_snapshot_file(snapshot, path, as_copy)`: streams an existing live file from the snapshot into `Root::writer` + `AtomicWriter::commit` (replace preserves `fileid`, tags, and favorite; copy writes to a non-colliding sibling `stem (snapshot).ext` with `|old| old.is_none()`).
  - `restore_snapshot_dir(snapshot, path)`: reuses `restore_from` for a non-colliding sibling copy, with new identities and partial-copy cleanup. Directories are never replaced.
- Authenticated web UI routes (session-only; never public, never app-token):
  - `GET /web/view/{*path}`: when `snapshots = true` and target is a regular file or non-root directory, shows a native popover listing distinct versions. Files offer Download, Restore as copy, and Replace. Directories offer ZIP Download and Restore as copy only, with a generic size/free-space warning and a required confirmation; no recursive size scan is done to render the page.
  - `GET /web/version/{snapshot}/{*path}`: streams a snapshot file as `Content-Disposition: attachment` (256 KiB chunks, `nosniff`, strict CSP), or a directory through the existing bounded ZIP response (4 GiB / 65,535 entries). Live and snapshot types must match.
  - `POST /web/version/restore`: CSRF-verified, checks `writable_tenant` (`503` if read-only / low space), acquires `heavy_io` semaphore, runs the appropriate restore inside `dav::write::journaled` (ETag journal + ancestor ETag propagation + `write_lock` + index refresh), redirects `303` to `/web/view/<restored>`. Directory copy requires `confirm=1`; directory replace is refused.
- EN + FR translations in `src/i18n.rs`, `ROUTES` / `SURFACE.md` / `beastbox.example.toml` / `docs/admin/backup.md` updates, and `fs/snapshots.rs` coverage floor (`92%`) in `scripts/check.sh`.

### Non-goals (for later if needed)
- Nextcloud WebDAV versions endpoint (`/remote.php/dav/versions/{user}/…`).
- Restoring deleted files or directories (the live item must still exist with the same type), replacing a whole directory, and Nextcloud WebDAV folder versions. Deleted-item recovery remains covered by `.trash/` and CLI `beastbox restore`.
- Creating, deleting, or mounting ZFS snapshots from Beastbox (remains the host administrator's job, §0.3).
- Snapshot name prefix filtering in config (keep config minimal: a single `snapshots = true` boolean).

## Security & Operational Notes

- **Verified on FreeBSD 15.1 (2026-12-28)**:
  - `openat(user_root_fd, ".zfs/snapshot", O_RDONLY | O_DIRECTORY | O_RESOLVE_BENEATH)` and opening/reading files inside a snapshot succeed as an unprivileged user after `cap_rights_limit` + `cap_enter()`.
  - Inside a FreeBSD jail without `allow.mount.zfs`, ZFS snapshots become readable to the unprivileged daemon once pre-traversed (`ls`) from the host; host backup scripts must `umount` snapshots before `zfs destroy` during rotation (documented in `docs/admin/backup.md`).
- **Fail closed**:
  - `valid_snapshot_name`: 1..=128 ASCII chars in `[A-Za-z0-9_.:-]`, never starting with `.` (blocks `.`, `..`, `/`, NUL, control chars).
  - All snapshot access stays relative to `user.root()` via `O_RESOLVE_BENEATH | O_NOFOLLOW`; cross-user and cross-tenant access is structurally impossible.
  - Disabled by default (`snapshots = false`); endpoints return `404` when disabled.
  - `POST /web/version/restore` enforces session auth, CSRF token, `writable_tenant` (`503`), and `heavy_io` concurrency bound. Directory copies additionally require explicit size-warning confirmation and never replace the live tree.

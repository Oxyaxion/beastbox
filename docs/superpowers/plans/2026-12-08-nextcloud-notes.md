# Nextcloud Notes API v1 & Per-User Notes Folder Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement the Nextcloud Notes REST API v1.3 (`/index.php/apps/notes/api/v1/...`), `notes` capability advertising, and per-user notes folder configuration on `/web/account`, backed directly by plain `.md` files in each user's ZFS dataset.

**Architecture:** Add a per-user `notes_path` (default `"Notes"`) column to SQLite's `user` table (notes are always `.md`). Implement `src/nc/notes.rs` using bounded iterative `openat` walks over only `<user_root>/<notes_path>/` (never warming the full-dataset `UserIndex`), streaming `GET /notes` JSON responses in constant memory, and routing every mutation through `Root` + `dav::write::journaled` + `UserIndex` refresh so WebDAV, `.trash/`, favorites (`oc:favorite`), and desktop/web clients stay strictly in sync. Expose the same per-user `notes_path` setting on `/web/account` (`POST /web/account/notes`) with server-rendered askama HTML and zero new JS or crate dependencies.

**Tech Stack:** Rust (edition 2024, FreeBSD 15 target), `axum`, `serde` + `serde_json` (already installed), `rusqlite`, `askama`, `sha2`, `unicode-normalization`, `proptest`, `libfuzzer-sys`.

**Spec:** [docs/superpowers/specs/2026-12-08-nextcloud-notes-design.md](file:///home/mathieu/git/beastbox/docs/superpowers/specs/2026-12-08-nextcloud-notes-design.md)

## Global Constraints

- FreeBSD-only codebase (ZFS xattrs, Capsicum, `openat`): cross-check on Linux with `source ~/.local/opt/freebsd-cross/env.sh && cargo clippy --all-targets -- -D warnings && cargo test --no-run`; run tests in the local FreeBSD dev VM (`scripts/vm.sh up` once, then `scripts/vm.sh test <filter>`, and `scripts/vm.sh ci` at the end).
- Zero new crate dependencies in `Cargo.toml` (use existing `serde` and `serde_json`).
- No `unsafe` outside `src/fs/`; clippy denies `unwrap`, `expect`, `panic`, and direct indexing outside tests; no global state in `src/` (enforced by existing audit test).
- Every SQL query lives in `src/db/mod.rs` and filters by `tenant_id` (enforced by SQL audit test).
- Every HTTP route is registered in both `router()` and `ROUTES` in `src/http.rs` (enforced by route tenant audit test).
- Web UI: server-rendered askama HTML, zero new JS, strict CSP (no inline script/style/handler), reuse existing CSS classes (enforced by `web::audit`), EN + FR translations in `src/i18n.rs`, show a real rendered HTML+CSS preview of `/web/account` to the owner and wait for approval before committing UI changes.
- Format only touched files with `rustfmt --edition 2024 <file>`.
- Test fixtures use reserved names only (`alpha`/`beta`, `*.example`/`*.test`).

## Review Focus

1. **Trailing `?` and stale migrated IDs** (`PUT /index.php/apps/notes/api/v1/notes/577203?`, `POST /index.php/apps/notes/api/v1/notes?`): observed in production logs; must parse empty query cleanly and return `404` JSON with `X-Notes-API-Versions: 1.3`, never `400` or `500`. *(Pinned in Task 4)*
2. **Re-sending unchanged `title` and `category` on `PUT /notes/{id}`**: Android Notes sends the full note object on every save; when the normalized destination path equals the current path, `PUT` must update in place without triggering `(2)` collision suffixing or an unnecessary rename. *(Pinned in Task 3 & Task 4)*
3. **Cross-interface favorite & rename sync with `pruneBefore`**: toggling `oc:favorite` via WebDAV `PROPPATCH` or `/web/favorite`, or renaming via WebDAV `MOVE`, bumps `ctime` (not `mtime`); `modified = meta.mtime.max(meta.ctime)` and `note_etag` must ensure `GET /notes?pruneBefore=T` surfaces the update without altering WebDAV `etag::of(&meta)`. *(Pinned in Task 3 & Task 4)*
4. **Leading/trailing slashes and Unicode NFD in `notes_path`**: clients and users commonly pass `"/Notes/"` or `"Mes notes/"` or NFD accented names; normalization must trim leading/trailing `/` and whitespace and NFC-normalize while still rejecting `"/"`, `""`, `".."`, `".hidden"`, and `".trash"`. *(Pinned in Task 2 & Task 5)*
5. **Concurrent deletion between pass 1 (metadata walk) and pass 2 (streamed read) of `GET /notes`**: if a file disappears before its chunk is streamed, the JSON array must still be syntactically valid (comma emitted only immediately before a serialized element, never trailing). *(Pinned in Task 4)*

---

## File Structure

- `src/db/mod.rs` — Migration adding `user.notes_path`; `user_notes_path` and `user_set_notes_path`.
- `src/nc/notes.rs` — New module: validators/sanitizers, query/header parsing, ETag calculation, bounded iterative filesystem walk, journaled CRUD operations, HTTP handlers with streaming `GET /notes`, `#[cfg(feature = "fuzzing")] pub fn fuzz_notes`, unit & sanitizer proptest tests.
- `src/nc/notes_model.rs` — New `#[cfg(test)]` module: model-based proptest (`notes_follow_the_model`) + cross-tenant non-interference.
- `src/nc/mod.rs` — Module exports (`pub mod notes;`, `#[cfg(test)] mod notes_model;`); `capabilities` updated to emit `"notes"` block with optional authenticated `notes_path`.
- `src/http.rs` — Register Notes routes in `ROUTES` and `router()`; add Notes routes to `http::fuzz::request`; add E2E router tests.
- `templates/account.html`, `src/web/mod.rs`, `src/i18n.rs`, `src/web/tests.rs` — `#notes` section in `/web/account`, `POST /web/account/notes`, `Notice::Notes`, EN/FR copy, web E2E tests.
- `fuzz/fuzz_targets/notes.rs`, `fuzz/Cargo.toml`, `scripts/check.sh` — New fuzz target and CI list updates.
- `docs/dev/beastbox-plan.md`, `docs/dev/SURFACE.md` — Plan §1 scope note and updated attack surface / proxy SSO exemption list.

---

### Task 1: Per-User Notes Folder Setting in SQLite

**Files:**
- Modify: `src/db/mod.rs`

**Interfaces:**
- Consumes: existing `Db`, `TenantCtx`, `MIGRATIONS`, SQL audit test in `src/db/mod.rs`.
- Produces:
  - `pub fn Db::user_notes_path(&self, t: &TenantCtx, user: &str) -> Result<Option<String>>`
  - `pub fn Db::user_set_notes_path(&self, t: &TenantCtx, user: &str, notes_path: &str) -> Result<bool>`

- [ ] **Step 1: Write the failing DB tests in `src/db/mod.rs`**

Add `user_notes_path_roundtrip_and_isolation` inside `#[cfg(test)] mod tests` in `src/db/mod.rs`:
```rust
#[test]
fn user_notes_path_roundtrip_and_isolation() {
    let (_dir, db, a, b) = two_tenants(); // reuse existing two-tenant fixture in db::tests
    db.user_add(&a, "alice", "h", false).unwrap();
    db.user_add(&b, "alice", "h", false).unwrap();
    // Default after migration.
    assert_eq!(db.user_notes_path(&a, "alice").unwrap().as_deref(), Some("Notes"));
    // Update alpha/alice only.
    assert!(db.user_set_notes_path(&a, "alice", "Docs/Journal").unwrap());
    assert_eq!(db.user_notes_path(&a, "alice").unwrap().as_deref(), Some("Docs/Journal"));
    // Tenant beta/alice untouched.
    assert_eq!(db.user_notes_path(&b, "alice").unwrap().as_deref(), Some("Notes"));
    // Disabled or unknown user returns None / false.
    assert!(db.user_notes_path(&a, "nobody").unwrap().is_none());
    assert!(!db.user_set_notes_path(&a, "nobody", "Notes").unwrap());
}
```
*(Match the exact helper names already used in `src/db/mod.rs` tests.)*

- [ ] **Step 2: Verify the test fails to compile**

Run (cross-check): `source ~/.local/opt/freebsd-cross/env.sh && cargo test --no-run`
Expected: FAIL (`user_notes_path`, `user_set_notes_path` not found).

- [ ] **Step 3: Add migration, queries, and methods in `src/db/mod.rs`**

- Append a new entry to `MIGRATIONS`:
  ```sql
  ALTER TABLE user ADD COLUMN notes_path TEXT NOT NULL DEFAULT 'Notes';
  ```
- Add constants (both containing `tenant_id` for the SQL audit):
  - `const Q_USER_NOTES_PATH_GET: &str = "SELECT notes_path FROM user WHERE tenant_id = ?1 AND user_id = ?2 AND active = 1";`
  - `const Q_USER_NOTES_PATH_SET: &str = "UPDATE user SET notes_path = ?3 WHERE tenant_id = ?1 AND user_id = ?2 AND active = 1";`
- Register both query constants in the SQL audit array/list if `src/db/mod.rs` enumerates queries explicitly (verify how the SQL audit test in `src/db/mod.rs` collects queries).
- Implement `Db::user_notes_path` and `Db::user_set_notes_path`.

- [ ] **Step 4: Run DB tests and clippy**

Run:
1. `source ~/.local/opt/freebsd-cross/env.sh && cargo clippy --all-targets -- -D warnings`
2. `scripts/vm.sh test db::tests`
Expected: PASS (including the new test and the SQL `tenant_id` audit test).

- [ ] **Step 5: Format and commit**

```bash
rustfmt --edition 2024 src/db/mod.rs
git add src/db/mod.rs
git commit -m "feat(db): store per-user notes folder path"
```

---

### Task 2: Pure Validation, Sanitization, Query Parsing, and ETag Math

**Files:**
- Create: `src/nc/notes.rs`
- Modify: `src/nc/mod.rs` (add `pub mod notes;`)

**Interfaces:**
- Consumes: `crate::fs::{Meta, SafePath}`, `crate::etag::of`, `sha2::Sha256`, `unicode_normalization::UnicodeNormalization`.
- Produces (in `src/nc/notes.rs`):
  - Constants:
    - `pub const API_VERSION: &str = "1.3";`
    - `pub const APP_VERSION: &str = "4.11.0";`
    - `pub const NOTE_MAX_BYTES: usize = crate::web::render::PREVIEW_MAX;` (512 KiB)
    - `pub const NOTES_BODY_MAX: usize = 1024 * 1024;` (1 MiB)
    - `pub const MAX_NOTES: usize = 2_000;`
    - `pub const MAX_DIRS: usize = 500;`
    - `pub const MAX_NOTES_PATH_DEPTH: usize = 16;`
    - `pub const MAX_CATEGORY_DEPTH: usize = 16;`
    - `pub const MAX_TITLE_BYTES: usize = 200;`
  - `pub fn validate_notes_path(raw: &str) -> std::result::Result<SafePath, &'static str>`
  - `pub fn validate_category(raw: &str) -> std::result::Result<Option<SafePath>, &'static str>` (`Ok(None)` for empty/root category)
  - `pub fn sanitize_title(title: Option<&str>, content: &str) -> String` (for `POST`: derives from first non-empty content line if title missing/blank, else `"New note"`)
  - `pub fn sanitize_explicit_title(raw: &str) -> String` (for `PUT`: sanitizes given title, falls back to `"New note"` if empty after cleaning)
  - `pub(crate) fn note_ext(name: &str) -> Option<&str>` (returns `Some(suffix)` for `.md` case-insensitively, preserving original casing for stem stripping)
  - `pub(crate) fn note_etag(rel_path: &str, meta: &Meta) -> String`
  - `pub(crate) fn http_note_etag(etag: &str, exclude: u16) -> String` (unquoted hex; appends exclude hash/suffix when `exclude != 0`)
  - `pub(crate) fn collection_etag(category: Option<&str>, exclude: u16, prune_before: Option<i64>, entries: &[(u64, &str, i64)]) -> String`
  - `pub(crate) struct ListQuery { pub category: Option<String>, pub exclude: u16, pub prune_before: Option<i64>, pub chunk_size: Option<usize>, pub chunk_cursor: usize }` with `ListQuery::parse(raw_query: &str) -> Self` (note: percent-decodes values via `percent_encoding` / `form_field` semantics; ignores empty trailing `?` and unknown params).
  - `pub(crate) const EX_ETAG..EX_ERROR_TYPE: u16` bit flags for `exclude` (`id` never excludable).

- [ ] **Step 1: Write failing unit & proptest tests in `src/nc/notes.rs`**

Create `src/nc/notes.rs` with stub signatures and `#[cfg(test)] mod unit_tests` asserting:
- `validate_notes_path`:
  - Accepts `"Notes"`, `"/Notes/"`, `"  Documents/Notes/  "`, NFD `"e\u{301}crits"` -> NFC `"\u{e9}crits"`, depth 16 (`"a/".repeat(15) + "a"`). *(Covers Review Focus #4)*
  - Rejects `""`, `"/"`, `"   "`, `".."`, `"a/../b"`, `".hidden"`, `"Notes/.hidden"`, `".trash"`, `".beastbox-tmp"`, `"a\\b"`, `"a\0b"`, depth 17 (`"a/".repeat(16) + "a"`).
- `note_ext`: accepts `"a.md"` and `"a.MD"`; rejects `"a.txt"`, `"a.html"`, `".md"` (hidden).
- `validate_category`: accepts `""`, `"/"` -> `Ok(None)`, `"Work"`, `"/Work/Sub/"` -> `Ok(Some("Work/Sub"))`, depth 16; rejects `".."`, `".hidden"`, `"Work/.git"`, depth 17.
- `sanitize_title`:
  - Missing/blank title derives from first non-empty content line stripping leading `#` and spaces (`"\n  ## Shopping list \n- Milk"` -> `"Shopping list"`).
  - Strips `/`, `\`, control chars, `:`, `*`, `?`, `"`, `<`, `>`, `|`, leading `.`; truncates at 200 UTF-8 bytes on char boundary without panicking on multi-byte emoji/accents; `"..."` / `"///"` / `""` -> `"New note"`.
- `note_etag` & `http_note_etag`:
  - Changes when `etag::of(&meta)`, `rel_path`, or `meta.favorite` changes; `http_note_etag(e, 0) == e`, `http_note_etag(e, EX_CONTENT) != e`.
- `ListQuery::parse`:
  - Empty `""` -> defaults; `"pruneBefore=0"` -> `Some(0)`; `"category=Work%2FSub&exclude=content,etag,id&chunkSize=50&chunkCursor=100"` -> parses all fields, ignores `"id"` in exclude; malformed numbers ignored gracefully.
- `proptest` (`notes_sanitizers_never_escape_or_panic`):
  - For arbitrary `raw: String`, if `validate_notes_path(&raw)` returns `Ok(p)`, `p.depth() <= 16` and no component starts with `.`; if `validate_category(&raw)` returns `Ok(Some(c))`, `c.depth() <= 16` and no component starts with `.`; for any `(t, body)`, `let s = sanitize_title(t.as_deref(), &body);` is non-empty, `<= 200` bytes, does not start with `.`, and `SafePath::new(&format!("{s}.md")).is_ok()`.

- [ ] **Step 2: Verify tests fail**

Run: `scripts/vm.sh test nc::notes::unit_tests` (after `scripts/vm.sh up` if not running).
Expected: FAIL on stub implementations.

- [ ] **Step 3: Implement the pure functions in `src/nc/notes.rs` and export `pub mod notes;` in `src/nc/mod.rs`**

- `validate_notes_path`: trim ASCII whitespace, then trim leading/trailing `/`; reject empty; validate via `SafePath::new`; check `p.depth() <= MAX_NOTES_PATH_DEPTH` and `!p.as_str().split('/').any(|c| c.starts_with('.'))`.
- `validate_category`: trim leading/trailing `/`; if empty return `Ok(None)`; validate via `SafePath::new`; check `p.depth() <= MAX_CATEGORY_DEPTH` and `!p.as_str().split('/').any(|c| c.starts_with('.'))`.
- `sanitize_title` / `sanitize_explicit_title`: NFC normalize; map `/`, `\`, `:`, `*`, `?`, `"`, `<`, `>`, `|` and control chars to `' '` (dropping NUL/control); collapse consecutive whitespace or trim; `trim_start_matches('.')`; truncate to `<= MAX_TITLE_BYTES` respecting UTF-8 char boundaries (`floor_char_boundary` or char iteration); fallback to `"New note"`.
- `note_etag` / `http_note_etag` / `collection_etag`: SHA-256 truncated to 16 bytes -> `crate::hex(&out)`.
- `ListQuery::parse`: split on `&`, percent-decode key/value (`percent_encoding::percent_decode_str`), populate fields safely without panicking.

- [ ] **Step 4: Run tests and clippy**

Run:
1. `source ~/.local/opt/freebsd-cross/env.sh && cargo clippy --all-targets -- -D warnings`
2. `scripts/vm.sh test nc::notes::unit_tests`
Expected: PASS.

- [ ] **Step 5: Format and commit**

```bash
rustfmt --edition 2024 src/nc/notes.rs src/nc/mod.rs
git add src/nc/notes.rs src/nc/mod.rs
git commit -m "feat(notes): add path/title sanitizers, query parser and ETag helpers"
```

---

### Task 3: Bounded Filesystem Walk & Journaled Note Storage Operations

**Files:**
- Modify: `src/nc/notes.rs`

**Interfaces:**
- Consumes: `crate::auth::UserCtx`, `crate::fs::{Meta, Root, SafePath, AtomicWriter}`, `crate::dav::write::{journaled, write_status}`, `crate::etag`, `crate::nc::notes::*` (Task 2).
- Produces (crate-private / internal in `src/nc/notes.rs`):
  - `pub(crate) struct NoteEntry { pub id: u64, pub full_path: SafePath, pub rel_path: String, pub title: String, pub category: String, pub meta: Meta, pub etag: String, pub modified: i64 }`
  - `pub(crate) enum WalkError { NotADir, LimitExceeded, Io(std::io::Error) }`
  - `pub(crate) fn walk_notes(root: &Root, notes_path: &SafePath) -> std::result::Result<Vec<NoteEntry>, WalkError>` (iterative metadata-only walk; returns `Ok(vec![])` if `notes_path` does not exist; `Err(NotADir)` if `notes_path` is a regular file; `Err(LimitExceeded)` if `> MAX_NOTES` or `> MAX_DIRS`; skips hidden entries, symlinks/FIFOs, non-`.md` files, and files `> NOTE_MAX_BYTES`; sets `modified = meta.mtime.max(meta.ctime)`).
  - `pub(crate) enum FolderState { Exists, Missing, NotADir, TooLarge }`
  - `pub(crate) fn inspect_notes_folder(root: &Root, notes_path: &SafePath) -> FolderState` (for `/web/account` status display in Task 5).
  - `pub(crate) fn read_note_content(root: &Root, path: &SafePath) -> std::io::Result<std::result::Result<String, ()>>` (`Ok(Err(()))` when non-UTF-8 or `> NOTE_MAX_BYTES`; reads at most `NOTE_MAX_BYTES + 1` bytes).
  - `pub(crate) fn create_note_fs(u: &UserCtx, notes_path: &SafePath, title: Option<&str>, content: &str, category: Option<&SafePath>, favorite: bool, modified: Option<i64>) -> std::result::Result<(NoteEntry, String), StatusCode>`
  - `pub(crate) fn update_note_fs(u: &UserCtx, notes_path: &SafePath, id: u64, if_match: Option<&str>, patch: NotePatch) -> std::result::Result<(NoteEntry, String), StatusCode>`
  - `pub(crate) fn delete_note_fs(u: &UserCtx, notes_path: &SafePath, id: u64) -> std::result::Result<(), StatusCode>`

- [ ] **Step 1: Write failing filesystem-layer unit tests in `src/nc/notes.rs`**

Add `#[cfg(test)] mod fs_tests` using a temporary `Env` / `UserCtx` (same pattern as `src/dav/write.rs` / `src/http.rs` tests) covering:
- `walk_missing_folder_returns_empty` and `walk_regular_file_returns_not_a_dir`.
- `walk_skips_hidden_symlinks_binaries_and_oversized`: `.hidden.md`, `.sub/a.md`, `plain.txt`, `photo.jpg`, `big.md` (512 KiB + 1) are ignored; `ok.md`, `sub/deep.md`, `UPPER.MD` are returned with correct `title`, `category`, `modified == meta.mtime.max(meta.ctime)`.
- `walk_fails_closed_above_max_notes_and_max_dirs`: verify at 2,000 notes (or helper parameterized cap tested at/above cap) returns `Ok`, at 2,001 returns `Err(WalkError::LimitExceeded)`; same for `MAX_DIRS` (500 vs 501).
- `create_note_collisions_2_through_99_and_409_at_100`: creating 99 notes with same title creates `"Foo.md"`, `"Foo (2).md"`, ..., `"Foo (99).md"`; the 100th returns `StatusCode::CONFLICT`.
- `update_note_resending_unchanged_title_and_category_keeps_path`: *(Review Focus #2)* `PUT` with identical `title` and `category` and new `content` updates in place (no `"Foo (2).md"`, `fileid` preserved, old file ETag precondition enforced).
- `update_note_favorite_and_rename_preserve_fileid_and_bump_modified`: *(Review Focus #3)* toggling `favorite` or renaming/moving to a nested category keeps `id` (`oc:fileid`), updates `note_etag`, keeps `modified = max(mtime, ctime)` advancing, and renews ancestor folder ETags; WebDAV `etag::of(&meta)` is unchanged on favorite-only update.
- `update_note_refuses_non_utf8_with_415_and_etag_mismatch_with_412`.
- `delete_note_moves_to_trash_and_restores_identity`.

- [ ] **Step 2: Verify tests fail**

Run: `scripts/vm.sh test nc::notes::fs_tests`
Expected: FAIL.

- [ ] **Step 3: Implement walk and journaled CRUD helpers in `src/nc/notes.rs`**

Key algorithm details to pin:
- `walk_notes_bounded(root, notes_path, max_notes, max_dirs)` (internal parameterized helper so boundary tests can exercise both small and real caps fast):
  - Check `root.meta(Some(notes_path))`: `NotFound` -> `Ok(vec![])`; `!is_dir` -> `Err(WalkError::NotADir)`.
  - Iterative stack of `(SafePath, String /* category */, usize /* depth */)`; count visited dirs (`> max_dirs` -> `LimitExceeded`); for each entry from `root.read_dir(Some(&dir))`:
    - Skip names starting with `.`.
    - If `meta.is_dir`: if `depth < MAX_CATEGORY_DEPTH`, push onto stack (else skip deeper subdirs).
    - If `meta.is_file`: if `note_ext(&name).is_some() && meta.size <= NOTE_MAX_BYTES as u64`: increment note count (`> max_notes` -> `LimitExceeded`), build `NoteEntry` with `id = etag::fileid(&meta)`, `etag = note_etag(&rel_path, &meta)`, `modified = meta.mtime.max(meta.ctime)`.
- `ensure_dirs(root, target_dir)`: iterate prefixes of `target_dir`, calling `root.mkdir(&prefix)` and ignoring `AlreadyExists` (returning `Conflict` if an ancestor is a regular file).
- `pick_free_path(root, dir, stem, ext)`: test `<stem><ext>`, then `<stem> (2)<ext>`..`<stem> (99)<ext>` via `root.meta`; return first `NotFound`, or `StatusCode::CONFLICT`.
- `create_note_fs`: wrap `ensure_dirs` + `AtomicWriter` (`commit` with `|old| old.is_none()`, optional validated `mtime` bounded to `1..=MAX_MTIME` like `dav::write`) + optional `root.set_favorite(Some(&path), true)` inside `dav::write::journaled(u, &root, &parents, ...)` + `u.tenant().index().refresh(...)` (matching how `dav::write` updates the index!).
- `update_note_fs`:
  1. Walk to locate `current` by `id` (`404` if absent; `503` on `LimitExceeded`; `409` on `NotADir`).
  2. Check `if_match`: if `Some(hdr)` and `!etag_matches(hdr, &current.etag)` -> `412`.
  3. Verify existing file is valid UTF-8 (`read_note_content` -> `Ok(Err(()))` -> `415`).
  4. Compute desired category (keep `current.category` if `patch.category.is_none()`) and desired stem (keep `current.title` if `patch.title.is_none()`, else `sanitize_explicit_title`), keeping the existing file's extension (`note_ext`).
  5. Compute `desired_path`; if `desired_path == current.full_path`, keep `final_path = current.full_path` (no rename, no collision suffixing!); otherwise `ensure_dirs` + `pick_free_path` + `root.rename(&current.full_path, &final_path, false, u.user())`.
  6. If `patch.content` is `Some(body)` (or `patch.modified` is `Some` with content write): write atomically with `AtomicWriter::commit` checking `old.is_some_and(|m| etag::of(m) == raw_file_etag)` (`Refused::Precondition` -> `412`).
  7. If `patch.favorite` is `Some(fav)` and `fav != current.meta.favorite`: `root.set_favorite(Some(&final_path), fav)`.
  8. Wrap mutations in `journaled` covering old and new parent directories; refresh index; re-read final `Meta` to build the returned `NoteEntry`.
- `delete_note_fs`: locate by `id` (`404`), call `journaled(..., || root.trash(&current.full_path, u.user()))`, refresh index.

- [ ] **Step 4: Run tests and clippy**

Run:
1. `source ~/.local/opt/freebsd-cross/env.sh && cargo clippy --all-targets -- -D warnings`
2. `scripts/vm.sh test nc::notes`
Expected: PASS.

- [ ] **Step 5: Format and commit**

```bash
rustfmt --edition 2024 src/nc/notes.rs
git add src/nc/notes.rs
git commit -m "feat(notes): implement bounded folder walk and journaled note CRUD"
```

---

### Task 4: HTTP Handlers, Streaming `GET /notes`, Capabilities & Router Wiring

**Files:**
- Modify: `src/nc/notes.rs`
- Modify: `src/nc/mod.rs`
- Modify: `src/http.rs`

**Interfaces:**
- Consumes: `Db::user_notes_path`, `Db::user_set_notes_path` (Task 1); validators, query parser, ETags, walk/CRUD helpers (Tasks 2–3); `crate::http::{App, ClientIp, blocking, require_user}`; `crate::dav::write::writable_tenant`.
- Produces:
  - Handlers in `src/nc/notes.rs`:
    - `pub async fn list(State<Arc<App>>, Extension<TenantCtx>, Extension<ClientIp>, Uri, HeaderMap) -> Response`
    - `pub async fn get(State<Arc<App>>, Extension<TenantCtx>, Extension<ClientIp>, Path<String>, Uri, HeaderMap) -> Response`
    - `pub async fn create(State<Arc<App>>, Extension<TenantCtx>, Extension<ClientIp>, HeaderMap, Body) -> Response`
    - `pub async fn update(State<Arc<App>>, Extension<TenantCtx>, Extension<ClientIp>, Path<String>, HeaderMap, Body) -> Response`
    - `pub async fn delete(State<Arc<App>>, Extension<TenantCtx>, Extension<ClientIp>, Path<String>, HeaderMap) -> Response`
    - `pub async fn get_settings(State<Arc<App>>, Extension<TenantCtx>, Extension<ClientIp>, HeaderMap) -> Response`
    - `pub async fn put_settings(State<Arc<App>>, Extension<TenantCtx>, Extension<ClientIp>, HeaderMap, Bytes) -> Response`
  - Updated `nc::capabilities(State<Arc<App>>, Extension<TenantCtx>, Extension<ClientIp>, Uri, HeaderMap) -> Response` in `src/nc/mod.rs`.
  - Routes wired in `router()` and listed in `ROUTES` in `src/http.rs`:
    - `GET`, `POST` `/index.php/apps/notes/api/v1/notes`
    - `GET`, `PUT`, `DELETE` `/index.php/apps/notes/api/v1/notes/{id}`
    - `GET`, `PUT` `/index.php/apps/notes/api/v1/settings`

- [ ] **Step 1: Write failing E2E router tests in `src/http.rs`**

Add comprehensive E2E tests in `src/http.rs` (`#[cfg(test)] mod tests`):
- `notes_capabilities_authenticated_vs_anonymous`:
  - Anonymous `GET /ocs/v2.php/cloud/capabilities?format=json` returns `200` with `"notes":{"api_version":["1.3"],"version":"4.11.0","notes_path":null}`.
  - Authenticated with app password returns `"notes_path":"Notes"` (and reflects updated path after `PUT /settings`).
  - Bad credentials return `200` with `"notes_path":null` (no leak, still rate-limited on repeated failures).
- `notes_crud_streaming_etags_and_query_params`:
  - `GET /index.php/apps/notes/api/v1/notes?pruneBefore=0` on missing folder -> `200`, `[]`, header `X-Notes-API-Versions: 1.3`, `ETag`.
  - `POST /index.php/apps/notes/api/v1/notes?` (trailing `?`, Review Focus #1) creates note -> `200`, returns `id`, `etag`, `title`, `content`, `category`, `favorite`, `modified`, `readonly: false`, `error: false`, `errorType: ""`.
  - `PUT /index.php/apps/notes/api/v1/notes/577203?` (stale migrated ID + trailing `?`, Review Focus #1) -> `404` JSON with `X-Notes-API-Versions: 1.3`.
  - `PUT /notes/{id}` re-sending unchanged `title` + `category` + new `content` keeps exact path/title without `(2)` suffix (Review Focus #2).
  - `PUT /notes/{id}` with wrong `If-Match` -> `412`; with matching `If-Match` -> `200`.
  - `GET /notes` with matching `If-None-Match` -> `304` (both unchunked and with `chunkSize=1`, no `chunkCursor`); with `exclude=content` returns different HTTP `ETag` so full `GET` does not get a false `304`; `chunkSize=1` emits `X-Notes-Chunk-Cursor: 1` and second page with `chunkCursor=1` ignores `If-None-Match` and returns remaining item without cursor header.
  - `pruneBefore` returns `{"id": <id>}` for unchanged notes and full object for newer notes; `category` filters exact category (including nested `"Work/Sub"`).
  - `DELETE /notes/{id}` -> `200`, moves file to `.trash/` (verified via WebDAV trashbin PROPFIND), subsequent `GET /notes/{id}` -> `404`.
  - Concurrent vanish during streamed `GET /notes` helper test -> still emits valid JSON array without trailing comma (Review Focus #5).
- `notes_webdav_favorites_and_etag_interop`:
  - *(Review Focus #3)* Toggling `favorite` via Notes API appears in WebDAV `PROPFIND oc:favorite` (`1`); toggling via WebDAV `PROPPATCH oc:favorite` bumps `modified` and `note_etag` so `GET /notes?pruneBefore=<before>` returns the updated `favorite: false` while WebDAV `d:getetag` stayed unchanged.
  - Creating/editing/deleting a note renews ancestor folder `d:getetag` visible to WebDAV `PROPFIND`.
- `notes_refusals_and_cross_tenant_isolation`:
  - Human password -> `401` (no argon2); web session cookie -> `401`.
  - `read_only = true` -> `POST`/`PUT`/`DELETE /notes*` and `PUT /settings` return `503`; `GET /notes` returns notes with `readonly: true`.
  - Body `> 1 MiB` or `content > 512 KiB` -> `413`.
  - Non-UTF-8 `.md` file -> `GET /notes` and `GET /notes/{id}` return `readonly: true, error: true, errorType: "not_utf8", content: ""`; `PUT /notes/{id}` -> `415`.
  - `notes_path` pointing to an existing regular file -> `409`.
  - `PUT /settings` rejects invalid `notesPath` (`""`, `".."`, `".trash"`, `".hidden"`) and non-`.md` `fileSuffix` (`".txt"`, `".html"`) with `400`; accepts `"/Journal/"` (with or without `"fileSuffix": ".md"`) and normalizes to `"Journal"`.
  - Cross-user (bob vs alice on tenant `alpha`) and **cross-tenant** (`beta` vs `alpha`): cannot read/update/delete by guessing `id` (`404`), cannot see or alter `notes_path`.
  - Route tenant audit (`ROUTES`) passes with all new routes.

- [ ] **Step 2: Verify tests fail**

Run: `source ~/.local/opt/freebsd-cross/env.sh && cargo test --no-run`
Expected: FAIL (handlers not yet defined).

- [ ] **Step 3: Implement HTTP handlers in `src/nc/notes.rs`, update `nc::capabilities` in `src/nc/mod.rs`, and wire routes in `src/http.rs`**

Key details to pin:
- Body reader helper `read_json_body(body: Body, max: usize) -> Result<Bytes, Response>` reads frames incrementally up to `max` bytes, returning `413 Payload Too Large` immediately on overflow (only called *after* `require_user`).
- Streaming `GET /notes`:
  - Pass 1 (`blocking`): load `notes_path` via `db.user_notes_path`, `walk_notes`, filter by `category` if given, sort by `(id, rel_path)`, compute `collection_etag`, check `If-None-Match` when `q.chunk_cursor == 0`, slice `(chunk_cursor, chunk_size)`, compute optional `next_cursor`.
  - Pass 2 (`Body::from_stream` via `futures_util::stream::unfold`): hold `(Root, Vec<NoteEntry>, usize /* index */, bool /* wrote_any */, bool /* closed */, ListQuery, bool /* read_only */)`. On each step:
    - If `index == entries.len()`: emit `"]"` once and finish.
    - For `entry = &entries[index]`: if `q.prune_before.is_some_and(|t| entry.modified <= t)`, serialize `{"id": entry.id}` without disk I/O; otherwise in `blocking`, call `read_note_content(&root, &entry.full_path)`:
      - If `Err(NotFound)` (concurrently deleted): skip without emitting a comma or corrupting JSON!
      - If `Ok(Ok(text))`: serialize Note JSON (respecting `q.exclude`).
      - If `Ok(Err(()))`: serialize Note JSON with `content: ""`, `readonly: true`, `error: true`, `errorType: "not_utf8"`.
    - Prepend `if !wrote_any { "[" } else { "," }`, set `wrote_any = true` (and if empty list or all vanished, emit `"[]"`).
- `nc::capabilities`: extract `Extension(t): Extension<TenantCtx>`, `Extension(ip): Extension<ClientIp>`, `h: HeaderMap`; if `h.contains_key(header::AUTHORIZATION)`, call `require_user(&app, &t, ip, &h).await.ok()` and look up `db.user_notes_path` in `blocking`; serialize `"notes":{"api_version":["1.3"],"version":"4.11.0","notes_path":...}` using `serde_json::to_string` for `notes_path` (or `null`).
- Wire routes in `src/http.rs` `router()` and add to `ROUTES` (including `"GET"`, `"POST"` `/index.php/apps/notes/api/v1/notes`, `"GET"`, `"PUT"`, `"DELETE"` `/index.php/apps/notes/api/v1/notes/1`, `"GET"`, `"PUT"` `/index.php/apps/notes/api/v1/settings`).

- [ ] **Step 4: Run tests and clippy**

Run:
1. `source ~/.local/opt/freebsd-cross/env.sh && cargo clippy --all-targets -- -D warnings`
2. `scripts/vm.sh test notes_`
3. `scripts/vm.sh test http::tests`
Expected: PASS (including route tenant audit and all new E2E tests).

- [ ] **Step 5: Format and commit**

```bash
rustfmt --edition 2024 src/nc/notes.rs src/nc/mod.rs src/http.rs
git add src/nc/notes.rs src/nc/mod.rs src/http.rs
git commit -m "feat(nc): implement Nextcloud Notes API v1.3 endpoints and capabilities"
```

---

### Task 5: Per-User Notes Folder Section on `/web/account`

**Files:**
- Modify: `templates/account.html`
- Modify: `src/web/mod.rs`
- Modify: `src/i18n.rs`
- Modify: `src/http.rs` (`ROUTES`: add `("POST", "/web/account/notes")`)
- Modify: `src/web/tests.rs`

**Interfaces:**
- Consumes: `Db::user_notes_path`, `Db::user_set_notes_path` (Task 1); `nc::notes::{validate_notes_path, inspect_notes_folder, FolderState}` (Tasks 2–3).
- Produces:
  - Route `POST /web/account/notes` handled by `account_notes` in `src/web/mod.rs`.
  - `Notice::Notes(StatusCode, &'static str)` variant in `src/web/mod.rs`.
  - Section `<section id="notes" aria-labelledby="t-notes">` in `templates/account.html` using only existing CSS classes (`.champ`, `.ligne`, `.aide`, `.info`, `.alerte`).

- [ ] **Step 1: Write failing web E2E tests in `src/web/tests.rs`**

Add `account_notes_settings_ui_and_api_sync` in `src/web/tests.rs`:
- `GET /web/account` renders the `#notes` section with default `Notes`, and status message indicating the folder will be created on the first note.
- `POST /web/account/notes` without CSRF -> refused (`403`).
- `POST /web/account/notes` with invalid path (`"../etc"`, `".trash"`, `""`, `".hidden"`) -> `400`, error alert shown, saved setting unchanged.
- `POST /web/account/notes` with valid `notes_path="/Mes notes/"` -> `200`, displays normalized `Mes notes`, and `GET /index.php/apps/notes/api/v1/settings` + authenticated `capabilities` immediately return `"Mes notes"` (and `fileSuffix: ".md"`).
- Creating the folder on disk updates the status hint on `GET /web/account` to "exists"; putting a regular file at that path shows the conflict warning.
- `read_only = true` -> `POST /web/account/notes` returns `503`.
- Cross-user & cross-tenant isolation: alice's change does not affect bob or beta/alice.
- Existing `web::audit` test passes (HTML well-formed, strict CSP, CSRF present, no unknown CSS classes, no unused CSS classes).

- [ ] **Step 2: Verify tests fail**

Run: `scripts/vm.sh test account_notes_settings_ui_and_api_sync`
Expected: FAIL.

- [ ] **Step 3: Implement `#notes` section in `templates/account.html`, handler in `src/web/mod.rs`, translations in `src/i18n.rs`, and `ROUTES` entry in `src/http.rs`**

- Add fields to `AccountPage`: `notes_path: String`, `notes_state: &'static str` (`"exists" | "missing" | "file" | "limit"`), `notes_msg: &'static str`, `notes_error: bool`.
- In `account_tf`, load `db.user_notes_path` and `inspect_notes_folder` inside the existing `blocking` block.
- In `account_notes`: check `need_form`, check `app.settings.read_only` (`503`), validate `notes_path` via `nc::notes::validate_notes_path`, call `db.user_set_notes_path`, render `account` with `Notice::Notes(...)`.
- Add `<section id="notes" aria-labelledby="t-notes">` in `templates/account.html` (right after `#appareils` or `#langue`), using only existing classes in `static/app.css`, with `<label for="notes-path">` and `Save` button.
- Add EN -> FR strings to `src/i18n.rs` (keeping `i18n` tests green).

- [ ] **Step 4: Run web tests, front-end audit, and generate real HTML+CSS preview for owner**

Run:
1. `source ~/.local/opt/freebsd-cross/env.sh && cargo clippy --all-targets -- -D warnings`
2. `scripts/vm.sh test web::tests::account_notes`
3. `scripts/vm.sh test web::audit`
4. `scripts/vm.sh test i18n`
5. Render a real HTML preview of `/web/account` (using the real template and `static/app.css`) and present it to the owner for visual approval before committing (`CLAUDE.md` rule).

- [ ] **Step 5: Format and commit (after owner preview approval)**

```bash
rustfmt --edition 2024 src/web/mod.rs src/web/tests.rs src/i18n.rs src/http.rs
git add templates/account.html src/web/mod.rs src/web/tests.rs src/i18n.rs src/http.rs
git commit -m "feat(web): let each user configure their notes folder on /web/account"
```

---

### Task 6: Model-Based Proptest & Fuzz Target

**Files:**
- Create: `src/nc/notes_model.rs`
- Modify: `src/nc/mod.rs` (add `#[cfg(test)] mod notes_model;`)
- Modify: `src/nc/notes.rs` (add `#[cfg(feature = "fuzzing")] pub fn fuzz_notes(data: &[u8])`)
- Modify: `src/http.rs` (extend `http::fuzz::request` with Notes routes)
- Create: `fuzz/fuzz_targets/notes.rs`
- Modify: `fuzz/Cargo.toml` (register `[[bin]] name = "notes"`)
- Modify: `scripts/check.sh` (add `notes` to fuzz target list; add `notes_sanitizers_never_escape_or_panic` to long proptest list — `notes_follow_the_model` is already matched by `_the_model`)

**Interfaces:**
- Consumes: `http::router`, `http::tests::{A, B, Env, basic, call, env, send, token}`, `nc::notes::{validate_notes_path, validate_category, sanitize_title, ListQuery}`.
- Produces:
  - `nc::notes_model::notes_follow_the_model` (`#[test]` proptest, 48 cases by default, 3000 with `PROPTEST_CASES=3000`).
  - `fuzz/fuzz_targets/notes.rs` compiling under `--features fuzzing`.

- [ ] **Step 1: Write `src/nc/notes_model.rs` (`notes_follow_the_model`)**

Model-based test following `src/nc/share_model.rs`:
- Operations enum `Op`:
  - `Create { title, content, category, favorite }`
  - `Update { idx, title, content, category, favorite, use_if_match, stale_etag }`
  - `Delete { idx }`
  - `List { category, prune_before, exclude_content, chunk_size }`
  - `SetSettings { path }`
- After every step:
  - Compare HTTP status codes, returned fields (`id`, `title`, `content`, `category`, `favorite`, `etag`), and `GET /notes` list against the in-memory model.
  - Verify `If-Match` with stale ETag -> `412` and leaves model unchanged.
  - Verify tenant `beta`'s notes and files remain completely untouched.

- [ ] **Step 2: Write `fuzz_notes` in `src/nc/notes.rs`, `fuzz/fuzz_targets/notes.rs`, and update `fuzz/Cargo.toml`, `src/http.rs`, and `scripts/check.sh`**

- `fuzz_notes(data: &[u8])`:
  - Splits bytes to exercise: JSON deserialization of `CreateBody`, `UpdateBody`, `SettingsBody`; `ListQuery::parse`; `validate_notes_path` (asserting valid `SafePath` + no `.` component when `Ok`); `validate_category` (same); `sanitize_title` (asserting non-empty, `<= 200` bytes, valid `SafePath` with `.md`).
- Add Notes API paths (`GET/POST /index.php/apps/notes/api/v1/notes`, `GET/PUT/DELETE /index.php/apps/notes/api/v1/notes/<id>`, `GET/PUT /index.php/apps/notes/api/v1/settings`, `POST /web/account/notes`) into `http::fuzz::request` in `src/http.rs`.

- [ ] **Step 3: Run model test, fuzz build check, and clippy**

Run:
1. `source ~/.local/opt/freebsd-cross/env.sh && cargo clippy --all-targets -- -D warnings && cargo check --features fuzzing`
2. `scripts/vm.sh test notes_follow_the_model`
Expected: PASS.

- [ ] **Step 4: Format and commit**

```bash
rustfmt --edition 2024 src/nc/notes_model.rs src/nc/notes.rs src/nc/mod.rs src/http.rs fuzz/fuzz_targets/notes.rs
git add src/nc/notes_model.rs src/nc/notes.rs src/nc/mod.rs src/http.rs fuzz/fuzz_targets/notes.rs fuzz/Cargo.toml scripts/check.sh
git commit -m "test(notes): add model-based proptest and fuzz target"
```

---

### Task 7: Documentation (`beastbox-plan.md`, `SURFACE.md`) & Full VM Verification

**Files:**
- Modify: `docs/dev/beastbox-plan.md` (§1 line 160)
- Modify: `docs/dev/SURFACE.md` (routes table, body limit note, capabilities note, SSO proxy exemption list)

**Interfaces:**
- Consumes: finalized routes, limits, and test names from Tasks 1–6.
- Produces: up-to-date architecture plan and security surface documentation, plus full green CI run.

- [ ] **Step 1: Update `docs/dev/beastbox-plan.md` and `docs/dev/SURFACE.md`**

- In `docs/dev/beastbox-plan.md` (§1): note that Nextcloud Notes API v1.3 (backed by plain `.md` files in a user-configured folder) is an explicit exception while other third-party Nextcloud apps remain out of scope.
- In `docs/dev/SURFACE.md`:
  - Update `/ocs/v{1,2}.php/cloud/capabilities` row (optional app-password auth for user's `notes_path`; `null` otherwise).
  - Add `/index.php/apps/notes/api/v1/notes`, `/notes/{id}`, `/settings` rows under Group (b) authenticated (app password only, `NOTES_BODY_MAX = 1 MiB` read after auth, `NOTE_MAX_BYTES = 512 KiB`, `MAX_NOTES = 2_000`, `MAX_DIRS = 500`, fail-closed `503`, fuzzed by `fuzz/fuzz_targets/notes.rs` and `http`, model-tested by `nc::notes_model`).
  - Add `POST /web/account/notes` under web session POST routes (session + CSRF).
  - Add `/index.php/apps/notes/` to **Paths to exempt from the SSO on the proxy**.

- [ ] **Step 2: Run full local CI in clean FreeBSD VM**

Run: `scripts/vm.sh ci`
Expected: PASS — format, clippy, `cargo deny`, `cargo machete`, `cargo vet --locked`, `cargo geiger`, entire test suite, front-end audit, and coverage floors all green.

- [ ] **Step 3: Commit docs**

```bash
git add docs/dev/beastbox-plan.md docs/dev/SURFACE.md docs/superpowers/specs/2026-12-08-nextcloud-notes-design.md docs/superpowers/plans/2026-12-08-nextcloud-notes.md
git commit -m "docs: document Nextcloud Notes API v1.3 scope, design, plan and attack surface"
```

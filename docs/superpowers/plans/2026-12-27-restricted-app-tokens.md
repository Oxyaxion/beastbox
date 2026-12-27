# Restricted App Passwords Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add per-key `read_only` and optional `scope` (single folder prefix) restrictions to Beastbox app passwords, enforced uniformly across WebDAV, chunked uploads, SEARCH, trashbin, thumbnails, OCS, Notes API, and MCP, configurable from `/web/account`.

**Architecture:** `app_token` gains additive `read_only` and `scope` columns in SQLite; `verify_basic` and `verify_bearer` populate `TokenAccess` on `UserCtx` (failing closed on invalid DB values). Every protocol handler checks `UserCtx` before `writable()` or disk I/O, chunked upload staging isolates uploads by `user.beastbox.scope` xattr on `.beastbox-uploads/<id>/`, and `/web/account` adds native HTML controls (zero JS) with EN+FR translations.

**Tech Stack:** Rust 2024 (FreeBSD 15), `axum`, `rusqlite`, `askama`, `proptest`, `libc` (`extattr_*_fd`), zero new crates.

**Spec:** `docs/superpowers/specs/2026-12-27-restricted-app-tokens-design.md`

## Global Constraints

- Priorities (§0.1): data integrity > security > performance/memory > features.
- `#![forbid(unsafe_code)]` outside `src/fs/`; clippy denies `unwrap`, `expect`, `panic`, direct indexing; no global state in `src/`.
- Zero new crates in `Cargo.toml` / `Cargo.lock`.
- Every SQL query lives in `src/db/mod.rs`, is listed in `QUERIES`, and filters by `tenant_id`.
- Every filesystem access uses `Root` (`openat` with `O_RESOLVE_BENEATH | O_NOFOLLOW` and descriptor-based `extattr_*_fd`, Capsicum-safe).
- Web UI: server-rendered askama HTML, zero new JS, strict CSP, EN + FR in `src/i18n.rs`, passes `web::audit`, real rendered HTML+CSS preview approved by owner before committing UI changes.
- Cross-check on Linux: `source ~/.local/opt/freebsd-cross/env.sh && cargo clippy --all-targets -- -D warnings && cargo test --no-run`. Real FreeBSD tests & full gates: `scripts/vm.sh test` and `scripts/vm.sh ci`.
- Format only touched files (`rustfmt --edition 2024 <file>`).

## Review Focus

- **Sibling prefix collision (`mcp` vs `mcp2/secret.txt`, `mcp-old/a.txt`)**: must return `403` on WebDAV/MCP and never appear in `SEARCH` or `/core/preview` (`404`) — pinned in Tasks 1, 2, 3, 4.
- **Boundary folder mutation (`DELETE`/`MOVE`/`PUT`/`PROPPATCH` or `COPY` overwrite onto `scope` itself)**: must return `403`, never delete, rename, or replace the boundary folder, while `MKCOL` on a missing `scope` is allowed — pinned in Tasks 1, 2, 4.
- **Cross-scope chunked upload poisoning**: scoped key touching an unrestricted client's upload ID (or vice versa, including pre-created IDs) must return `403` on `MKCOL`-exists/`PUT`/`PROPFIND`/`DELETE`/`MOVE .file` — pinned in Task 2.
- **Root and intermediate ancestor probing (`/` or `Work` when `scope = "Work/MCP"`)**: must return `403` on `PROPFIND`/`GET`/`HEAD`/`files_list`/`files_stat` with zero sibling leakage — pinned in Tasks 1, 2, 4.
- **Unicode NFD/NFC & malformed stored scope**: web form normalizes `/Été/` and NFD `e\u{301}te\u{301}` to NFC `SafePath`; a corrupted DB `scope` (e.g. `../etc` or `.trash`) fails closed (`Err` -> HTTP `503`), never degrades to unrestricted — pinned in Tasks 1, 5.

---

### Task 1: SQLite Migration and `TokenAccess` Model

**Files:**
- Modify: `src/db/mod.rs`
- Modify: `src/auth/mod.rs`
- Modify: `src/db/mod.rs` tests, `src/auth/mod.rs` tests

**Interfaces:**
- Consumes: `crate::fs::SafePath`
- Produces:
  - `db::TokenAuth { pub user_id: String, pub read_only: bool, pub scope: Option<String> }`
  - `db::TokenRow` with added fields `pub read_only: bool, pub scope: Option<String>`
  - `Db::token_add(&self, t: &TenantCtx, id: &str, user: &str, mac: &[u8], label: &str, read_only: bool, scope: Option<&str>) -> Result<()>`
  - `Db::token_user(&self, t: &TenantCtx, mac: &[u8]) -> Result<Option<TokenAuth>>`
  - `auth::TokenAccess { pub read_only: bool, pub scope: Option<SafePath> }`
  - `auth::parse_token_scope(raw: &str) -> std::result::Result<Option<SafePath>, &'static str>`
  - `auth::new_app_password_with_access(db: &Db, t: &TenantCtx, user: &str, label: &str, access: &TokenAccess) -> Result<String>`
  - `UserCtx` methods: `access(&self) -> &TokenAccess`, `is_read_only(&self) -> bool`, `scope(&self) -> Option<&SafePath>`, `is_restricted(&self) -> bool`, `allows_read(&self, path: Option<&SafePath>) -> bool`, `allows_write(&self, path: Option<&SafePath>) -> bool`, `allows_mkdir(&self, path: &SafePath) -> bool`, `covers_folder(&self, folder: &SafePath) -> bool`

- [ ] **Step 1: Write failing unit tests and proptest in `src/auth/mod.rs` and `src/db/mod.rs`**

In `src/auth/mod.rs` tests:
- `token_access_boundaries`: asserts `TokenAccess { read_only: false, scope: Some(sp("Work/MCP")) }` allows `read` on `Work/MCP` and `Work/MCP/a.txt`, refuses `read` on `None`, `Work`, `Work/MCP2`, `Work/MCP2/a.txt`, `Other`; allows `write` strictly on `Work/MCP/a.txt`, refuses `write` on `Work/MCP`, `None`, `Work/MCP2/a.txt`; allows `mkdir` on `Work/MCP` and `Work/MCP/sub`, refuses `mkdir` on `Work` and `Work/MCP2`; asserts `read_only: true` refuses `write` and `mkdir` everywhere; asserts `parse_token_scope` trims ` /mcp/ ` -> `Some("mcp")`, `""` / `"/"` -> `None`, NFD `"e\u{301}te\u{301}"` -> `Some("\u{e9}t\u{e9}")`, refuses `"../x"`, `".trash"`, `".beastbox-tmp"`, `"a/".repeat(65)`.
- `restricted_tokens_round_trip_and_fail_closed`: creates unrestricted, read-only, scoped writable, and scoped read-only tokens for `alice`; verifies `verify_basic` and `verify_bearer` return the exact `TokenAccess`; directly corrupts a row's `scope` to `"../escape"` and `".trash"` in SQLite and asserts both `verify_basic` and `verify_bearer` return `Err(_)` (fail closed).
- `proptest` `token_access_rules_hold`: generates arbitrary valid `SafePath` scope and path strings and asserts:
  1. `allows_write(p)` implies `allows_read(p)`
  2. `read_only` implies `!allows_write(p)` and `!allows_mkdir(p)`
  3. `scope.is_some()` implies `!allows_read(None)` and `!allows_write(Some(scope))`
  4. sibling prefix `format!("{scope}x")` never passes `allows_read`

In `src/db/mod.rs` tests:
- Assert `token_add` + `token_user` + `token_list` preserve `read_only` and `scope`, and existing `every_query_filters_by_tenant` stays green.

- [ ] **Step 2: Cross-compile to confirm tests fail before implementation**

Run: `source ~/.local/opt/freebsd-cross/env.sh && cargo test --no-run`
Expected: FAIL (missing `TokenAccess`, `TokenAuth`, new fields/methods).

- [ ] **Step 3: Implement SQLite migration & `db` queries in `src/db/mod.rs`**

Append migration to `MIGRATIONS`:
```sql
ALTER TABLE app_token ADD COLUMN read_only INTEGER NOT NULL DEFAULT 0 CHECK (read_only IN (0, 1));
ALTER TABLE app_token ADD COLUMN scope TEXT;
```
Update `Q_TOKEN_ADD`, `Q_TOKEN_USER`, `Q_TOKEN_LIST`, `TokenRow`, add `TokenAuth`, and update `Db::token_add` / `Db::token_user` / `Db::token_list` and existing callers in `src/db/mod.rs` tests.

- [ ] **Step 4: Implement `TokenAccess`, `parse_token_scope`, and `UserCtx` accessors in `src/auth/mod.rs`**

Add `TokenAccess` field (defaulting to `TokenAccess::default()`) to `UserCtx`, add all access methods using strict `/` segment prefix check, implement `parse_token_scope`, add `new_app_password_with_access` (keep `new_app_password` delegating to it with `TokenAccess::default()`), and populate `TokenAccess` in `verify_basic` and `verify_bearer` (failing closed with `Err(Error::Invalid("invalid token scope".into()))` when `SafePath::new` fails on a stored `Some(scope)`).

- [ ] **Step 5: Verify cross-compile + FreeBSD VM tests**

Run: `source ~/.local/opt/freebsd-cross/env.sh && cargo clippy --all-targets -- -D warnings && cargo test --no-run`
Run in VM: `scripts/vm.sh test -- --lib auth:: db::`
Expected: clippy clean, all `auth::` and `db::` tests PASS.

- [ ] **Step 6: Commit**

```bash
rustfmt --edition 2024 src/db/mod.rs src/auth/mod.rs
git add src/db/mod.rs src/auth/mod.rs
git commit -m "feat(db,auth): add read_only and scope access restrictions to app tokens"
```

---

### Task 2: WebDAV Files, Chunked Uploads, `SEARCH`, and Trashbin Enforcement

**Files:**
- Modify: `src/fs/write.rs`
- Modify: `src/dav/mod.rs`
- Modify: `src/dav/write.rs`
- Modify: `src/dav/upload.rs`
- Modify: `src/dav/search.rs`
- Modify: `src/dav/trashbin.rs`
- Test: `src/fs/write.rs`, `src/http.rs`

**Interfaces:**
- Consumes: `UserCtx` access methods from Task 1 (`is_read_only`, `scope`, `is_restricted`, `allows_read`, `allows_write`, `allows_mkdir`)
- Produces:
  - `Root::create_upload(&self, id: &SafePath, scope: Option<&SafePath>) -> io::Result<()>` (on uploads root)
  - `Root::check_upload_scope(&self, id: &SafePath, scope: Option<&SafePath>) -> io::Result<()>` (on uploads root; returns `EACCES` on mismatch or non-UTF-8 xattr, `ENOENT` if missing)
  - Full WebDAV / upload / `SEARCH` / trashbin enforcement on `UserCtx`

- [ ] **Step 1: Write failing tests in `src/fs/write.rs` and `src/http.rs`**

In `src/fs/write.rs` tests:
- `upload_scope_isolation`: creates upload `u1` with `scope = Some("mcp")` and `u2` with `scope = None`; asserts `check_upload_scope` succeeds for matching scope and returns `EACCES` for mismatched scope (`None` vs `Some("mcp")`, `Some("mcp")` vs `Some("other")`, `Some("mcp")` vs `Some("mcp2")`), and `create_upload` on existing `u1` returns `EACCES` for wrong scope and `EEXIST` for same scope.

In `src/http.rs` tests:
- `restricted_tokens_webdav_and_uploads`: creates 4 tokens for `alice` (full, read-only unscoped, writable scoped `mcp`, read-only scoped `mcp`) plus a `beta` tenant token:
  - WebDAV `OPTIONS`: read-only returns `Allow: OPTIONS, GET, HEAD, PROPFIND`.
  - WebDAV `PROPFIND`: scoped returns `403` on `/`, `/other`, `/mcp2`, `/Work` (nested scope test); returns `207` on `/mcp` with `oc:permissions = GCK` (writable) or `G` (read-only), `share-permissions = 0`, empty `share-types`; child file inside `mcp/` has `GDNVW` (writable) or `G` (read-only).
  - WebDAV `GET` / `HEAD`: `403` outside scope (including `HEAD /`, `GET /mcp2/x.txt`), `200` inside scope.
  - WebDAV writes (`PUT`, `MKCOL`, `DELETE`, `PROPPATCH`, `MOVE`, `COPY`): read-only gets `403` everywhere (even when server is not read-only); writable scoped `mcp` can `MKCOL /mcp` (when missing), `PUT /mcp/a.txt`, `MKCOL /mcp/sub`, `PROPPATCH /mcp/a.txt`, `COPY /mcp/a.txt -> /mcp/b.txt`, `MOVE /mcp/b.txt -> /mcp/c.txt`, `DELETE /mcp/c.txt`; gets `403` on `DELETE /mcp`, `MOVE /mcp -> /mcp/x`, `PUT /mcp`, `PROPPATCH /mcp`, `MOVE /mcp/a.txt -> /out.txt`, `COPY /out.txt -> /mcp/stolen.txt`, `PUT /mcp2/a.txt`.
  - Chunked uploads: read-only gets `403` on `MKCOL`/`PUT`/`PROPFIND`/`DELETE`/`MOVE .file`; writable scoped `mcp` succeeds assembling into `/mcp/big.bin`, gets `403` assembling into `/out.bin` or `/mcp` or `/mcp2/big.bin`, gets `403` on `MKCOL`/`PUT` with out-of-scope `Destination`, and gets `403` trying to `PUT`/`PROPFIND`/`DELETE`/`MOVE .file` on an unrestricted token's in-flight upload (and vice versa: unrestricted token gets `403` on a scoped token's pre-created upload ID).
  - WebDAV `SEARCH`: scoped `mcp` returns only matches under `mcp/` (never `/out.txt` or `/mcp2/a.txt`).
  - WebDAV Trashbin: scoped `mcp` gets `403` on `PROPFIND`/`MOVE`/`DELETE`; read-only unscoped gets `207` on `PROPFIND`, `Allow: OPTIONS, PROPFIND` on `OPTIONS`, and `403` on `MOVE`/`DELETE`.

- [ ] **Step 2: Implement `XATTR_UPLOAD_SCOPE`, `create_upload`, and `check_upload_scope` in `src/fs/write.rs`**

Add `const XATTR_UPLOAD_SCOPE: &CStr = c"beastbox.scope";`.
- `create_upload(&self, id: &SafePath, scope: Option<&SafePath>)`: try `self.mkdir(id)`; if `Ok(_)`, when `let Some(s) = scope`, open `id` and `xattr_set(fd, XATTR_UPLOAD_SCOPE, s.as_str().as_bytes())` (removing `id` on error so no untagged dir leaks); if `Err(EEXIST)`, call `self.check_upload_scope(id, scope)?` then return `Err(EEXIST)` (so mismatched scope returns `EACCES` -> `403` while same scope preserves `EEXIST` -> `405` for Android resume).
- `check_upload_scope(&self, id: &SafePath, scope: Option<&SafePath>)`: open `id`, read `xattr_get(fd, XATTR_UPLOAD_SCOPE)?`, decode UTF-8 (invalid UTF-8 -> `EACCES`), compare with `scope.map(SafePath::as_str)`, return `Ok(())` or `Err(EACCES)`.

- [ ] **Step 3: Enforce `TokenAccess` in `src/dav/{mod,write,upload,search,trashbin}.rs`**

- `src/dav/mod.rs`:
  - `ALLOW_RO = "OPTIONS, GET, HEAD, PROPFIND"`; `OPTIONS` selects `ALLOW_RO` when `d.u.is_read_only()`.
  - `PROPFIND`: check `d.u.allows_read(path.as_ref())` -> `403` before reading body/disk. Pass `TokenAccess` into `propfind`/`render` so `oc:permissions`, `ocs:share-permissions`, and `oc:share-types` follow the §5.3 matrix (and skip DB `share_list` when `d.u.is_restricted()`).
  - `GET` / `HEAD`: check `d.u.allows_read(path.as_ref())` -> `403`.
- `src/dav/write.rs`:
  - `proppatch`, `put`, `delete`: check `d.u.allows_write(path.as_ref())` -> `403` before `writable(d)`.
  - `mkcol`: check `path.as_ref().is_some_and(|p| d.u.allows_mkdir(p))` -> `403` before `writable(d)`.
  - `move_copy`: parse `Destination` first (or check `from` first: for `MOVE` require `d.u.allows_write(Some(&from))`, for `COPY` require `d.u.allows_read(Some(&from))`, then after resolving `to`, require `d.u.allows_write(Some(&to))` -> `403` before `writable(d)`).
- `src/dav/upload.rs`:
  - At top of `dispatch_upload`: if `d.u.is_read_only()` -> `403`.
  - In `create` (`MKCOL`) and `chunk` (`PUT`): if `Destination` header is present, resolve it and require `d.u.allows_write(to.as_ref())` -> `403`.
  - In `create`: use `up.create_upload(&id, u.scope())`.
  - In `chunk`, `PROPFIND`, `DELETE`, `assemble`: call `up.check_upload_scope(&id, u.scope())` (maps `EACCES` -> `403`, `ENOENT` -> `404`).
  - In `assemble`: check `d.u.allows_write(Some(&to))` -> `403` before `writable(d)` and `heavy_io`.
- `src/dav/search.rs`:
  - When `s.query` is `Some(ref mut q)` and `let Some(scope) = u.scope()`, set `q.under = Some(scope.clone())`.
- `src/dav/trashbin.rs`:
  - After user match: if `u.scope().is_some()` -> `403` on all methods.
  - When `u.is_read_only()`: `OPTIONS` returns `Allow: OPTIONS, PROPFIND`; `MOVE` and `DELETE` return `403` before `writable(d)`.

- [ ] **Step 4: Verify cross-compile + FreeBSD VM tests**

Run: `source ~/.local/opt/freebsd-cross/env.sh && cargo clippy --all-targets -- -D warnings && cargo test --no-run`
Run in VM: `scripts/vm.sh test -- --lib fs::write:: dav:: http::tests::restricted_tokens_webdav`
Expected: clippy clean, all new and existing tests PASS.

- [ ] **Step 5: Commit**

```bash
rustfmt --edition 2024 src/fs/write.rs src/dav/mod.rs src/dav/write.rs src/dav/upload.rs src/dav/search.rs src/dav/trashbin.rs src/http.rs
git add src/fs/write.rs src/dav/mod.rs src/dav/write.rs src/dav/upload.rs src/dav/search.rs src/dav/trashbin.rs src/http.rs
git commit -m "feat(dav,fs): enforce app-token read_only and scope restrictions with upload isolation"
```

---

### Task 3: Nextcloud Endpoints (`preview`, OCS Shares & Capabilities, Notes API)

**Files:**
- Modify: `src/nc/mod.rs`
- Modify: `src/nc/share.rs`
- Modify: `src/nc/notes.rs`
- Test: `src/http.rs`

**Interfaces:**
- Consumes: `UserCtx` access methods from Task 1 (`is_read_only`, `scope`, `is_restricted`, `allows_read`, `covers_folder`)
- Produces: Enforcement across `/index.php/core/preview`, `/ocs/v{1,2}.php/cloud/capabilities`, `/ocs/v{1,2}.php/apps/files_sharing/api/v1/shares[/{id}]`, and `/index.php/apps/notes/api/v1/{notes,notes/{id},settings}`

- [ ] **Step 1: Write failing E2E tests in `src/http.rs`**

Add `restricted_tokens_nc_preview_shares_and_notes`:
- `/index.php/core/preview`: scoped `mcp` gets `200` for an image inside `mcp/` and `404` for a valid `fileId` of an image at root or inside `mcp2/`; read-only unscoped gets `200`.
- `/ocs/v1.php/apps/files_sharing/api/v1/shares` and `/ocs/v2.php/…`:
  - Read-only unscoped: `GET` -> `200`; `POST`, `PUT`, `DELETE` -> bare HTTP `403` (including on OCS **v1**, NOT HTTP 200!).
  - Scoped `mcp` (writable or read-only): `GET`, `POST`, `PUT`, `DELETE` -> bare HTTP `403` on both v1 and v2.
- `/ocs/v2.php/cloud/capabilities`: when `notes_path = "Notes"`, scoped `mcp` gets `"notes_path": null`; scoped `Notes` gets `"notes_path": "Notes"`.
- `/index.php/apps/notes/api/v1/…` (with `notes_path = "Notes"`):
  - Scoped `mcp`: `GET /notes`, `POST /notes`, `GET/PUT/DELETE /notes/{id}`, `GET/PUT /settings` -> `403`.
  - Scoped `Notes` (writable): `GET /notes`, `POST /notes`, `GET/PUT/DELETE /notes/{id}`, `GET /settings` -> `200`; `PUT /settings` -> `403`.
  - Scoped `Notes` (read-only) & unscoped read-only: `GET /notes` and `GET /notes/{id}` -> `200` with `"readonly": true`; `GET /settings` -> `200`; `POST /notes`, `PUT /notes/{id}`, `DELETE /notes/{id}`, `PUT /settings` -> `403`.

- [ ] **Step 2: Implement enforcement in `src/nc/mod.rs`, `src/nc/share.rs`, `src/nc/notes.rs`**

- `src/nc/mod.rs`:
  - `preview`: set `q.under = u.scope().cloned()` and verify `u.allows_read(Some(&p))` (returning `Lookup::NotFound` if false).
  - `capabilities`: filter fetched `notes_path` by `crate::nc::notes::validate_notes_path(&p).ok().is_some_and(|sp| u.covers_folder(&sp))` so uncovered `notes_path` becomes `None` (`null`).
- `src/nc/share.rs`:
  - In `shares` and `share` right after `require_user`:
    - If `u.scope().is_some()` -> `return StatusCode::FORBIDDEN.into_response();`
    - If `u.is_read_only() && method != Method::GET` -> `return StatusCode::FORBIDDEN.into_response();`
- `src/nc/notes.rs`:
  - Helper `check_notes_read(u: &UserCtx, np: &SafePath) -> Result<(), Response>`: returns `status_err(StatusCode::FORBIDDEN)` if `!u.covers_folder(np)`.
  - Helper `check_notes_write(u: &UserCtx, np: &SafePath) -> Result<(), Response>`: returns `status_err(StatusCode::FORBIDDEN)` if `u.is_read_only() || !u.covers_folder(np)`.
  - Apply `check_notes_read` in `list`, `get`, `get_settings`; apply `check_notes_write` in `create`, `update`, `delete`; in `put_settings` check `if u.is_restricted() { return status_err(StatusCode::FORBIDDEN); }` before reading body.
  - Pass `app.settings.read_only || u.is_read_only()` as `read_only` in `list` (`stream_notes_body`) and `get` (`serialize_note`).

- [ ] **Step 3: Verify cross-compile + FreeBSD VM tests**

Run: `source ~/.local/opt/freebsd-cross/env.sh && cargo clippy --all-targets -- -D warnings && cargo test --no-run`
Run in VM: `scripts/vm.sh test -- --lib nc:: http::tests::restricted_tokens_nc`
Expected: clippy clean, all tests PASS.

- [ ] **Step 4: Commit**

```bash
rustfmt --edition 2024 src/nc/mod.rs src/nc/share.rs src/nc/notes.rs src/http.rs
git add src/nc/mod.rs src/nc/share.rs src/nc/notes.rs src/http.rs
git commit -m "feat(nc): enforce app-token restrictions on previews, OCS shares, capabilities and Notes"
```

---

### Task 4: MCP Enforcement

**Files:**
- Modify: `src/mcp/mod.rs`
- Modify: `src/mcp/tools.rs`
- Test: `src/mcp/tests.rs`

**Interfaces:**
- Consumes: `UserCtx` access methods from Task 1 (`is_read_only`, `scope`, `allows_read`, `allows_write`, `allows_mkdir`)
- Produces: Filtered `tools/list`, restriction-aware `initialize` `instructions`, and `403` enforcement across all 13 MCP tools.

- [ ] **Step 1: Write failing E2E tests in `src/mcp/tests.rs`**

Add `restricted_tokens_mcp_profiles_and_isolation`:
- Creates 4 tokens for `alice`: full access, read-only unscoped, writable scoped `mcp`, read-only scoped `mcp` (plus `bob` and `beta` tokens).
- `initialize`: asserts `instructions` contains `"This key is read-only."` for read-only keys, `"This key is restricted to folder 'mcp'."` for scoped keys, both for read-only+scoped, and neither for full access.
- `tools/list`: asserts read-only keys see only `["files_search", "files_list", "files_stat", "files_get"]`; writable keys (both full and scoped) see all 13 tools.
- `tools/call`:
  - Read-only unscoped: all 4 read tools succeed anywhere; all 9 write tools (`files_put`, `files_upload_start`, `files_upload_chunk`, `files_upload_finish`, `files_upload_abort`, `files_mkdir`, `files_move`, `files_copy`, `files_delete`) return `isError: true` with `error.status == 403`.
  - Writable scoped `mcp`:
    - `files_search(query, path: None)` defaults to `mcp` (`scope == "mcp"`) and never returns `/out.txt` or `/mcp2/x.txt`; `files_search(query, path: Some("out"))` -> `403`; `files_search(query, path: Some("mcp/sub"))` -> succeeds.
    - `files_list`/`files_stat`: `path: None` or `"mcp2"` -> `403`; `path: Some("mcp")` -> succeeds.
    - `files_get`: `"mcp/a.txt"` -> succeeds; `"out.txt"` / `"mcp2/a.txt"` -> `403`.
    - `files_mkdir`: `"mcp"` (if missing) and `"mcp/sub"` -> succeed; `"out"` / `"mcp2"` -> `403`.
    - `files_put`, `files_delete`: `"mcp/a.txt"` -> succeed; `"mcp"`, `"out.txt"`, `"mcp2/a.txt"` -> `403`.
    - `files_move`: inside `mcp/` -> succeeds; moving `mcp` itself or moving out of/into `mcp` -> `403`.
    - `files_copy`: inside `mcp/` -> succeeds; copying from outside `mcp/` or to outside `mcp/` -> `403`.
    - `files_upload_start` -> `files_upload_chunk` -> `files_upload_finish`: assembling into `"mcp/big.bin"` succeeds; assembling into `"out.bin"` or `"mcp"` returns `403`.
  - Read-only scoped `mcp`: read tools succeed only inside `mcp/`; write tools return `403` even inside `mcp/`.
  - Full-access key alongside restricted keys continues to have full read/write everywhere.

- [ ] **Step 2: Implement MCP enforcement in `src/mcp/mod.rs` and `src/mcp/tools.rs`**

- `src/mcp/mod.rs`:
  - Pass `&ctx.user` to `initialize(params, &ctx.user)` and append `" This key is read-only."` (when `is_read_only()`) and/or `format!(" This key is restricted to folder '{}'.", s.as_str())` (when `scope()` is `Some(s)`).
  - Pass `ctx.user.is_read_only()` to `tools::tool_list(ctx.user.is_read_only())`.
- `src/mcp/tools.rs`:
  - `tool_list(read_only: bool)`: when `read_only`, filter to read-only tools (`files_search`, `files_list`, `files_stat`, `files_get`).
  - In `call()`: enforce `is_read_only()` -> `Err(status_error(StatusCode::FORBIDDEN))` before parsing arguments for all 9 write tools.
  - Enforce `scope`:
    - `search`: if `input.path` is `None`, use `ctx.user.scope().cloned()`; if `Some(p)`, parse `scope = path(p, true)?` and require `ctx.user.allows_read(scope.as_ref())` -> `403`.
    - `list`, `stat`: require `ctx.user.allows_read(dir.as_ref())` -> `403`.
    - `get`: require `ctx.user.allows_read(Some(&path))` -> `403`.
    - `put`, `upload_finish`, `delete`: require `ctx.user.allows_write(Some(&path))` -> `403`.
    - `mkdir`: require `ctx.user.allows_mkdir(&path)` -> `403`.
    - `move_entry`: require `ctx.user.allows_write(Some(&from)) && ctx.user.allows_write(Some(&to))` -> `403`.
    - `copy_entry`: require `ctx.user.allows_read(Some(&from)) && ctx.user.allows_write(Some(&to))` -> `403`.

- [ ] **Step 3: Verify cross-compile + FreeBSD VM tests**

Run: `source ~/.local/opt/freebsd-cross/env.sh && cargo clippy --all-targets -- -D warnings && cargo test --no-run`
Run in VM: `scripts/vm.sh test -- --lib mcp::`
Expected: clippy clean, all `mcp::` tests PASS.

- [ ] **Step 4: Commit**

```bash
rustfmt --edition 2024 src/mcp/mod.rs src/mcp/tools.rs src/mcp/tests.rs
git add src/mcp/mod.rs src/mcp/tools.rs src/mcp/tests.rs
git commit -m "feat(mcp): enforce app-token read_only and scope restrictions in initialize, tools/list and tools/call"
```

---

### Task 5: Account Web UI + Owner Visual Preview

**Files:**
- Modify: `templates/account.html`
- Modify: `src/web/mod.rs`
- Modify: `src/i18n.rs`
- Modify: `static/app.css` (only if needed; reuse existing `.champ` / `.ligne` classes to avoid unused CSS)
- Test: `src/web/tests.rs`, `src/web/audit.rs` (verify existing audit passes)

**Interfaces:**
- Consumes: `auth::parse_token_scope`, `auth::new_app_password_with_access`, `auth::TokenAccess`, `db::TokenRow.{read_only, scope}`
- Produces: Native HTML `access` + `scope` fields on both `/web/account` app-key forms and `Access` display in Connected devices list.

- [ ] **Step 1: Write failing tests in `src/web/tests.rs`**

Add `account_restricted_app_keys_form_and_display`:
- Posts to `POST /web/account/tokens` (both WebDAV and `for=mcp`):
  - Full access (`access=rw`, `scope=""`) -> `200`, created key works RW everywhere, Account page shows `"Full access"`.
  - Read only (`access=ro`, `scope=""`) -> `200`, created key works RO, Account page shows `"Read only"`.
  - Scoped writable (`access=rw`, `scope="/mcp/"`) -> `200`, created key is scoped to `mcp` (works even if `mcp` does not exist yet), Account page shows `"Folder: mcp"`.
  - Scoped read-only with NFD accent (`access=ro`, `scope="e\u{301}te\u{301}"`) -> `200`, normalized to NFC `été`, Account page shows `"Read only · Folder: été"`.
  - Invalid `access=admin` -> `400`, no key created.
  - Invalid `scope="../secret"` or `".trash"` -> `400`, no key created.
  - `scope` pointing to an existing regular file -> `400`, no key created.
  - Cross-tenant / missing CSRF / wrong reproof -> refused, no key created.
- Ensure `web::audit` renders `/web/account` with restricted tokens present and passes every HTML/CSP/CSS/label check (and `i18n` tests verify all new French translations exist).

- [ ] **Step 2: Update `templates/account.html`, `src/web/mod.rs`, and `src/i18n.rs`**

- In `templates/account.html`:
  - In `<ul class="liste-appareils">`: add `<div><dt>{{ lang.t("Access") }}</dt><dd>{{ t.access }}</dd></div>` inside each `<dl>`.
  - In both `<details class="ajout">` forms (`Add another software (rclone, WebDAV)` and `Connect an AI agent (MCP)`): add unique-ID `<select name="access">` (`rw`: `"Read and write"`, `ro`: `"Read only"`) and `<input name="scope" type="text" maxlength="255" placeholder="Notes, mcp…">` (`"Folder (optional)"`, helper `"Leave empty for all files."`) inside `.champ` divs.
  - Update the MCP helper copy to mention keys can be limited to read-only or a single folder.
- In `src/web/mod.rs`:
  - Add `access: String` field to `TokenView` formatted via `lang.t(...)` (`Full access`, `Read only`, `Folder: <scope>`, `Read only · Folder: <scope>`).
  - In `token_create`: validate `access` (`"" | "rw"` -> `false`, `"ro"` -> `true`, else `400`), validate `scope` via `auth::parse_token_scope`, check on disk via `root.meta(Some(&p))` that an existing target is not a regular file (`400` if `!m.is_dir`), call `auth::new_app_password_with_access`, and `tracing::info!(tenant = t.name(), user = w.u.user(), read_only, scoped = scope.is_some(), "app key created")`.
- In `src/i18n.rs`: add exact French translations for every new English string.

- [ ] **Step 3: Verify cross-compile + FreeBSD VM tests (including `web::audit` & `i18n`)**

Run: `source ~/.local/opt/freebsd-cross/env.sh && cargo clippy --all-targets -- -D warnings && cargo test --no-run`
Run in VM: `scripts/vm.sh test -- --lib web:: i18n::`
Expected: `web::audit`, `web::tests`, `i18n::` all PASS.

- [ ] **Step 4: Generate real rendered HTML+CSS preview of `/web/account` and get owner approval (`CLAUDE.md`)**

Render the real `AccountPage` template with real `static/app.css` into a preview file/screenshot (covering full access, read-only, scoped, and read-only+scoped keys in Connected devices, plus the open MCP/WebDAV forms), show it to the owner, and wait for approval before committing.

- [ ] **Step 5: Commit (after owner approves preview)**

```bash
rustfmt --edition 2024 src/web/mod.rs src/i18n.rs src/web/tests.rs
git add templates/account.html src/web/mod.rs src/i18n.rs src/web/tests.rs static/app.css
git commit -m "feat(web): add read_only and folder scope controls to account app-key forms"
```

---

### Task 6: Documentation, Fuzz Check, and Full FreeBSD VM CI

**Files:**
- Modify: `docs/dev/SURFACE.md`
- Modify: `docs/admin/mcp.md`
- Modify: `docs/dev/TESTING.md` (add `token_access_rules_hold` to the long proptest list)
- Modify: `scripts/check.sh` (add `token_access_rules_hold` to long proptest list if enumerated there)

- [ ] **Step 1: Update `docs/dev/SURFACE.md`, `docs/admin/mcp.md`, and `docs/dev/TESTING.md` / `scripts/check.sh`**

- Document per-key `read_only` and `scope` enforcement, `user.beastbox.scope` xattr on `.beastbox-uploads/<id>/`, and restricted OCS/Notes/preview/trashbin/MCP behavior in `docs/dev/SURFACE.md`.
- Update `docs/admin/mcp.md` to explain creating read-only or folder-scoped MCP keys (removing the outdated claim that MCP keys always have account-wide read/write reach).
- Add `token_access_rules_hold` to the long proptest list in `docs/dev/TESTING.md` and `scripts/check.sh`.

- [ ] **Step 2: Run full FreeBSD CI (`scripts/vm.sh ci`)**

Run: `scripts/vm.sh ci`
Expected: format, clippy (normal + `--features fuzzing`), `cargo deny`, `cargo machete`, `cargo vet --locked`, `cargo geiger`, all Rust tests, `bench-report.py check-names`, and per-module coverage floors ALL green!

- [ ] **Step 3: Commit docs & CI list**

```bash
git add docs/dev/SURFACE.md docs/admin/mcp.md docs/dev/TESTING.md scripts/check.sh
git commit -m "docs(surface,mcp): document restricted app passwords and register proptest"
```

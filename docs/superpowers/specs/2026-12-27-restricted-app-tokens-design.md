# Design: Restricted App Passwords (Read-Only & Folder Scope)

Date: 2026-12-27
Status: Approved

## 1. Intent and Why

Today, every app password (`app_token`) grants full read/write access to the authenticated user's entire dataset across WebDAV, OCS, Nextcloud Notes, previews, and MCP. With `/mcp` enabled (and for tools like `rclone`), users want to issue multiple independent revocable app keys for the same account with different least-privilege bounds—for example:
- an MCP key limited to **read-only** access (on the whole account or a single folder),
- an MCP key with **read/write** access confined to a dedicated folder such as `/mcp`,
- an `rclone` key with **full access**,
- another MCP key with **full access**.

Restrictions must hold regardless of which protocol the key is presented to (Basic on WebDAV/OCS/Notes/preview or Bearer on MCP) so a restricted key cannot bypass its bounds by switching endpoints.

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Add per-token optional restrictions to `app_token`: `read_only` (`bool`) and `scope` (`Option<SafePath>`), with a backwards-compatible SQLite migration (all existing keys remain full access).
- Carry `TokenAccess` on `UserCtx` (defaulting to unrestricted for web sessions, share owners, CLI, and unrestricted tokens) and enforce it uniformly across every app-token endpoint:
  - WebDAV files (`/remote.php/dav/files/{user}/…`, `/remote.php/webdav/…`)
  - WebDAV chunked uploads (`/remote.php/dav/uploads/{user}/…`)
  - WebDAV `SEARCH` (`/remote.php/dav`)
  - WebDAV trashbin (`/remote.php/dav/trashbin/{user}/…`)
  - Thumbnails (`/index.php/core/preview`)
  - OCS shares (`/ocs/v{1,2}.php/apps/files_sharing/api/v1/shares[/{id}]`) and capabilities
  - Nextcloud Notes API (`/index.php/apps/notes/api/v1/…`)
  - MCP (`POST /mcp`)
- Expose optional access controls ("Read and write" / "Read only", and optional folder path) in both app-key creation forms on `/web/account` (rclone/WebDAV and MCP), and display each key's access level in the Connected devices list.
- Zero new crate dependencies, zero new JavaScript, strict CSP/CSRF/reproof, EN + FR translations, full unit/E2E/proptest/audit test coverage, and `docs/dev/SURFACE.md` + `docs/admin/mcp.md` updates.

### Non-Goals
- **Chrooted / virtualized root** (exposing `scope/` as `/` to clients): rejected because it breaks canonical path consistency, ancestor ETags, and Nextcloud client expectations. Paths remain canonical account-relative paths (Option A).
- **In-place editing of an existing key's restrictions**: revoking and creating a new key is simpler and avoids stale client state.
- **Restricting Login Flow v2 or mobile QR tokens**: Nextcloud desktop and mobile apps expect full-account sync and remain unrestricted.
- **Per-protocol allowlists** (e.g. "MCP-only" vs "WebDAV-only"): app keys remain unified credentials bounded by capability (`read_only`) and path (`scope`).
- **Multiple folder scopes or glob patterns per key**: one optional folder prefix per key; create a second key if a second folder is needed.

### Anti-Goals
- Allowing a scoped key to list `/`, discover sibling folder names, probe `fileId`s outside `scope` via `/index.php/core/preview`, inspect or restore trash items outside `scope`, create/modify/revoke public shares, or mutate `notes_path` via `PUT /settings` to escape `scope`.
- Allowing a scoped key to delete, move, or overwrite the `scope` boundary folder itself.
- Failing open if a database row contains a corrupted/invalid `scope` value.
- Adding any crate dependency or weakening tenant/user isolation.

## 3. Approaches Considered

1. **Approach A (Chosen): Canonical-path restrictions on `UserCtx` enforced across all app-token protocols**
   - `TokenAccess { read_only: bool, scope: Option<SafePath> }` is loaded once when verifying an app token (`verify_basic` / `verify_bearer`) and carried on `UserCtx`.
   - Paths stay canonical (`mcp/file.txt`); any request outside `scope` or writing with `read_only` returns `403 Forbidden`.
   - Trade-off: minimal code, impossible to bypass by switching protocols, works cleanly with MCP and `rclone` (e.g. `rclone ls beastbox:mcp`), zero new crates. Clients targeting a scoped key must address paths under `<scope>/`.
2. **Approach B (Rejected): Virtual chroot (`scope/` exposed as `/`)**
   - Rewrites incoming/outgoing paths and `UserCtx::root()` to open the scope subdirectory directly.
   - Trade-off: breaks when the scope folder does not yet exist, breaks ancestor ETag propagation (`root.renew_etags_lenient` needs the user dataset root), breaks `UserIndex` paths and `.beastbox-uploads/` / `.trash/` which live at dataset root, and complicates Nextcloud clients.
3. **Approach C (Rejected): Enforce restrictions in MCP only**
   - Because MCP uses the same `app_token` table as WebDAV/OCS, a restricted MCP key could be used with `Authorization: Basic` on WebDAV to read/write the whole account. Rejected on security grounds.

## 4. Constraints (Beastbox Rules)

- **Priorities (§0.1)**: data integrity > security > performance/memory > features.
- **No `unsafe` outside `src/fs/`**; clippy denies `unwrap`, `expect`, `panic`, direct indexing; no global state in `src/`.
- **Capsicum**: all filesystem operations continue using `UserCtx::root()` (`openat` with `O_RESOLVE_BENEATH | O_NOFOLLOW`).
- **SQLite (§4.1, §5)**: all SQL stays in `src/db/mod.rs` and filters by `tenant_id` (enforced by `db::every_query_filters_by_tenant`). Migration is additive and backed up automatically before applying.
- **Web UI (§8, `CLAUDE.md`)**: server-rendered askama HTML, zero new JS, strict CSP, EN + FR strings in `src/i18n.rs`, passes `web::audit`, and real rendered HTML+CSS preview shown to the owner before committing.
- **Zero new crates**: no change to `Cargo.toml` / `Cargo.lock`.

## 5. Detailed Design

### 5.1 Data Model and SQLite Migration (`src/db/mod.rs`)

Append a numbered migration to `MIGRATIONS`:
```sql
ALTER TABLE app_token ADD COLUMN read_only INTEGER NOT NULL DEFAULT 0 CHECK (read_only IN (0, 1));
ALTER TABLE app_token ADD COLUMN scope TEXT;
```
Existing rows automatically receive `read_only = 0` and `scope = NULL` (full access).

Database queries updated (all remain in `QUERIES` and filter by `tenant_id`):
- `Q_TOKEN_ADD`: accepts `read_only` (`0` or `1`) and `scope` (`Option<&str>`).
- `Q_TOKEN_ADD_PENDING` (QR code): keeps `read_only = 0, scope = NULL` via column defaults.
- `Q_TOKEN_USER`: selects `t.user_id, t.last_used_at, t.expires_at, t.read_only, t.scope`.
- `Q_TOKEN_LIST`: selects `token_id, label, created_at, last_used_at, expires_at, read_only, scope`.

`TokenRow` gains:
```rust
pub read_only: bool,
pub scope: Option<String>,
```

`Db::token_user` returns `Result<Option<TokenAuth>>` (where `TokenAuth { user_id: String, read_only: bool, scope: Option<String> }`).

### 5.2 Access Model (`src/auth/mod.rs`)

Define `TokenAccess` and attach it to `UserCtx`:
```rust
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenAccess {
    pub read_only: bool,
    pub scope: Option<SafePath>,
}
```

Path containment helper (strict path-segment prefix, never byte prefix so `mcp2` never matches `mcp`):
```rust
fn is_strictly_under(path: &SafePath, scope: &SafePath) -> bool {
    path.as_str()
        .strip_prefix(scope.as_str())
        .is_some_and(|rest| rest.starts_with('/'))
}
```

Methods on `TokenAccess` (re-exposed on `UserCtx`):
- `is_read_only(&self) -> bool`
- `scope(&self) -> Option<&SafePath>`
- `is_restricted(&self) -> bool`: `self.read_only || self.scope.is_some()`
- `allows_read(&self, path: Option<&SafePath>) -> bool`:
  - `scope == None` -> `true`
  - `scope == Some(s)` -> `path.is_some_and(|p| p == s || is_strictly_under(p, s))`
- `allows_write(&self, path: Option<&SafePath>) -> bool`:
  - if `read_only` -> `false`
  - `scope == None` -> `true`
  - `scope == Some(s)` -> `path.is_some_and(|p| is_strictly_under(p, s))`
  - (The `scope` directory itself cannot be deleted, moved, overwritten, or `PROPPATCH`ed by a scoped token.)
- `allows_mkdir(&self, path: &SafePath) -> bool`:
  - if `read_only` -> `false`
  - `scope == None` -> `true`
  - `scope == Some(s)` -> `path == s || is_strictly_under(path, s)`
  - (Allows `MKCOL` on `scope` itself so `rclone` or MCP can create the configured folder if it does not yet exist; `MKCOL` never overwrites an existing file or folder.)
- `covers_folder(&self, folder: &SafePath) -> bool`: same as `allows_read(Some(folder))`.

Scope input parser (`auth::parse_token_scope(raw: &str) -> Result<Option<SafePath>, &'static str>`):
1. Trim ASCII whitespace, then trim leading and trailing `/`.
2. Empty result -> `Ok(None)` (unrestricted).
3. Otherwise `SafePath::new(trimmed)` -> `Ok(Some(p))` or `Err("Invalid folder path: nothing was created.")`.
   (`SafePath::new` normalizes to NFC and rejects `..`, `.`, `//`, `\`, NUL, control characters, depth > 64, length > 4096, and all reserved root names `.trash`, `.beastbox-tmp`, `.beastbox-uploads`, `.beastbox-manifest`.)

Fail-closed loading in `verify_basic` and `verify_bearer`:
- If `TokenAuth.scope` is `Some(raw)`, validate it with `SafePath::new(&raw)`. If invalid (e.g. corrupted DB), return `Err(Error::Invalid("invalid token scope"))` -> HTTP `503` (never degrade to unrestricted).
- Web sessions (`verify_session`), OIDC (`user_by_oidc`), `share_owner`, and `local_admin` always construct `UserCtx` with `TokenAccess::default()` (unrestricted).

`new_app_password_with_access(db, t, user, label, &access)` creates a restricted or unrestricted token; `new_app_password` stays as a thin wrapper passing `TokenAccess::default()` for Login Flow and existing callers.

### 5.3 Protocol Enforcement Matrix

All authorization checks run **before** `writable()` (`503`), `heavy_io` permits, or disk I/O so unauthorized requests deterministically return `403 Forbidden`.

| Surface | Read-only (unscoped) | Writable + `scope = S` | Read-only + `scope = S` |
|---|---|---|---|
| **WebDAV `OPTIONS`** | `200`, `Allow: OPTIONS, GET, HEAD, PROPFIND` | `200`, full `Allow` | `200`, read-only `Allow` |
| **WebDAV `PROPFIND`** | `207`, `oc:permissions = G`, `share-permissions = 0`, `share-types = empty` | `403` outside `S`; on `S`: `GCK`; strictly under `S`: `GDNVCK`/`GDNVW`; `share-permissions = 0`, `share-types = empty` | `403` outside `S`; inside `S`: `G`, `share-permissions = 0`, `share-types = empty` |
| **WebDAV `GET` / `HEAD`** | Allowed everywhere | Allowed on `S` and strictly under `S`; `403` outside (incl. `HEAD /`) | Same as writable + `S` |
| **WebDAV `PUT` / `DELETE` / `PROPPATCH`** | `403` | `403` unless target strictly under `S` | `403` |
| **WebDAV `MKCOL`** | `403` | `403` unless target == `S` or strictly under `S` | `403` |
| **WebDAV `MOVE`** | `403` | `403` unless **both** `from` and `to` strictly under `S` | `403` |
| **WebDAV `COPY`** | `403` | `403` unless `from` in `allows_read` and `to` strictly under `S` | `403` |
| **Chunked uploads `/uploads/`** | `403` on all methods | Scope-isolated staging via `user.beastbox.scope` xattr on `.beastbox-uploads/<id>/` (must equal `u.scope()` on `MKCOL`-exists/`PUT`/`PROPFIND`/`DELETE`/`MOVE`, else `403`); `MKCOL`/`PUT` check `Destination` if present; `MOVE .file` (`assemble`) requires `allows_write` on `Destination` | `403` on all methods |
| **WebDAV `SEARCH`** | Allowed (whole space) | `q.under = Some(S)` forced | `q.under = Some(S)` forced |
| **WebDAV Trashbin** | `PROPFIND` allowed (`Allow: OPTIONS, PROPFIND`); `MOVE`/`DELETE` -> `403` | `403` on all methods | `403` on all methods |
| **Thumbnails `/core/preview`** | Allowed | `q.under = Some(S)` + `allows_read` check; outside `S` -> `404` | Same |
| **OCS Shares** | `GET` allowed; `POST`/`PUT`/`DELETE` -> bare HTTP `403` | Bare HTTP `403` on all methods (`GET`/`POST`/`PUT`/`DELETE`) | Bare HTTP `403` on all methods |
| **OCS `capabilities`** | Normal | `notes_path: null` if `notes_path` is not covered by `S` | Same |
| **Notes API** | `GET /notes`, `GET /notes/{id}` allowed (`readonly: true`); `GET /settings` allowed; `POST`/`PUT`/`DELETE` -> `403` | If `S` covers `notes_path`: `GET`/`POST`/`PUT`/`DELETE` notes allowed, `GET /settings` allowed, `PUT /settings` -> `403`. Otherwise `403` on all Notes routes. | If `S` covers `notes_path`: `GET` notes (`readonly: true`) + `GET /settings` allowed; writes -> `403`. Otherwise `403` on all Notes routes. |
| **MCP `initialize`** | Appends `" This key is read-only."` to `instructions` | Appends `" This key is restricted to folder '<S>'."` to `instructions` | Appends both |
| **MCP `tools/list`** | Omits all write tools (`files_put`, `files_upload_*`, `files_mkdir`, `files_move`, `files_copy`, `files_delete`) | Full tool list | Omits all write tools |
| **MCP `tools/call`** | Write tools -> `403` before body decode/dispatch; read tools allowed | `files_search`: defaults `path: None` to `S`, refuses outside `S` (`403`); `files_list`/`stat`/`get`: `allows_read` (`403`); `files_put`/`upload_finish`/`delete`: `allows_write` (`403`); `files_mkdir`: `allows_mkdir` (`403`); `files_move`: `allows_write` both (`403`); `files_copy`: `allows_read(from)` + `allows_write(to)` (`403`) | Write tools -> `403`; read tools scoped to `S` (`403` outside) |

Notes on subtle cases:
- **Notes API & `scope = Notes`**: `POST /notes` creates files like `Notes/Title.md` (strictly under `Notes`), and `DELETE /notes/{id}` trashes `Notes/Title.md` (strictly under `Notes`), while `GET /notes` walks `Notes` (`allows_read(Some("Notes")) == true`). Creating the missing `Notes` folder on first note uses `mkdir("Notes")` (`allows_mkdir("Notes") == true`). `PUT /settings` is always `403` when `u.is_restricted()`.
- **Chunked upload staging isolation (call made after builder check)**: `.beastbox-uploads/<id>/` is tagged at `MKCOL` time with xattr `user.beastbox.scope = <S>` when created by a scoped key (absent for unrestricted keys). Every subsequent `PUT <id>/<n>`, `PROPFIND <id>`, `DELETE <id>`, and `MOVE <id>/.file` reads `user.beastbox.scope` via descriptor-based `extattr_get_fd` and requires exact equality with `u.scope().map(SafePath::as_str)` (`403` on mismatch; `MKCOL` on an existing `<id>` of a different scope also returns `403` instead of `405`). This prevents a scoped key from poisoning, inspecting, or aborting an unrestricted client's in-flight upload (e.g. Nextcloud desktop's numeric IDs without `Destination`) or vice versa.
- **OCS shares rejection format (call made after builder check)**: restricted keys rejected on `/ocs/v{1,2}.php/apps/files_sharing/api/v1/shares[/{id}]` receive a bare HTTP `403 Forbidden` right after `require_user` (matching `require_user`'s `401`/`429`/`503`), rather than going through `nc::share::reply()` which maps OCS v1 errors to HTTP `200 OK`.
- **MCP `files_upload_start` / `files_upload_chunk` / `files_upload_abort`**: `files_upload_start` takes no path, so a writable scoped token stages chunks in `.beastbox-uploads/mcp-…` tagged with `user.beastbox.scope = <S>`, and `files_upload_finish` enforces `allows_write(Some(&path))` (both in `mcp::tools` and in `dav::upload::assemble`). A read-only token is rejected with `403` at `files_upload_start`, `files_upload_chunk`, `files_upload_finish`, and `files_upload_abort`.
- **MCP `files_search`**: when `path` is omitted (`None`) on a scoped token, `query.under` automatically defaults to `Some(S)`, and the returned `"scope"` field reports `S.as_str()`. Passing an explicit `path` outside `S` returns `403`. Passing an explicit `path` inside `S` (e.g. `S/sub`) narrows further to `S/sub`.
- **MCP `files_list` / `files_stat` with `path: None` on a scoped token**: returns `403` (canonical root `""` is outside `S`); `initialize` instructions already state the exact allowed folder `<S>`.

### 5.4 Web Account UI (`templates/account.html`, `src/web/mod.rs`, `src/i18n.rs`)

In both `<details class="ajout">` forms (`Add another software (rclone, WebDAV)` and `Connect an AI agent (MCP)`), add two native HTML fields before the reproof field:
1. **Access** (`<select name="access">`):
   - `rw` (default): `Read and write` / `Lecture et écriture`
   - `ro`: `Read only` / `Lecture seule`
2. **Folder (optional)** (`<input name="scope" type="text" maxlength="255" placeholder="Notes, mcp…">`):
   - Label: `Folder (optional)` / `Dossier (facultatif)`
   - Helper text (`<small>`): `Leave empty for all files.` / `Laisser vide pour tous les fichiers.`

Update the MCP disclosure helper sentence to reflect that keys can be read-only or limited to one folder.

In `POST /web/account/tokens` (`token_create`):
1. Check session, CSRF, and `Reproof` (unchanged).
2. Parse `access`: `""` or `"rw"` -> `read_only = false`; `"ro"` -> `read_only = true`; anything else -> `400` (`"Invalid access level: nothing was created."`).
3. Parse `scope` with `auth::parse_token_scope`: invalid -> `400` (`"Invalid folder path: nothing was created."`).
4. If `scope = Some(p)`: check `root.meta(Some(&p))` — if it exists and is **not** a directory (`!m.is_dir`) -> `400` (`"A file already exists at this path: choose a folder."`). If it does not exist yet (`NotFound`), allow creation (the user may create it afterward or let `rclone`/MCP create it via `MKCOL`/`files_mkdir`).
5. Create token with `auth::new_app_password_with_access`, log `tracing::info!(tenant, user, read_only, scoped = scope.is_some(), "app key created")` (no secret logged), and render the Account page with the one-time key (and MCP JSON config when `for=mcp`).

In the Connected devices list (`<ul class="liste-appareils">`), add an `Access` `<dt>/<dd>` pair to each entry's `<dl>`:
- Full access (`!read_only && scope.is_none()`): `Full access` / `Accès complet`
- Read only (`read_only && scope.is_none()`): `Read only` / `Lecture seule`
- Scoped writable (`!read_only && scope.is_some()`): `Folder: <scope>` / `Dossier : <scope>`
- Scoped read-only (`read_only && scope.is_some()`): `Read only · Folder: <scope>` / `Lecture seule · Dossier : <scope>`

Per `CLAUDE.md`, a real rendered HTML+CSS preview of `/web/account` will be shown to the owner for approval before committing.

### 5.5 Testing, Coverage, and Documentation

- **Unit tests** (`src/auth/mod.rs`, `src/db/mod.rs`):
  - `TokenAccess` boundary matrix: exact match, strict child, sibling prefix (`mcp2`, `mcp2/a`), root `None`, read-only vs writable, `allows_mkdir` on `scope` vs outside, `parse_token_scope` (`/mcp/`, whitespace, NFC, traversal, reserved names, depth 64/65).
  - DB migration + `token_add` / `token_user` / `token_list` round-trip, fail-closed on corrupted `scope` in DB.
- **Property test** (`proptest` in `src/auth/mod.rs`):
  - `token_access_rules_hold`: for arbitrary valid `SafePath` scope and target paths, `allows_write` always implies `allows_read`, `read_only` never allows write or mkdir, root (`None`) is never allowed when scoped, sibling prefix (`{scope}x`) never passes `allows_read`, and `scope` itself never passes `allows_write`.
- **End-to-end router tests** (`src/http.rs`, `src/mcp/tests.rs`, `src/web/tests.rs`):
  - WebDAV files (OPTIONS, PROPFIND + `oc:permissions`, GET, HEAD, PUT, MKCOL, DELETE, PROPPATCH, MOVE, COPY) across read-only, scoped writable, scoped read-only, and unrestricted keys for the same user.
  - WebDAV chunked uploads (`MKCOL`/`PUT`/`MOVE .file`/`DELETE`/`PROPFIND`), `SEARCH`, trashbin.
  - Thumbnails (`/index.php/core/preview` cannot probe `fileId` outside `scope`), OCS shares, OCS capabilities.
  - Notes API (covered vs uncovered `notes_path`, `PUT /settings` refused when restricted, `readonly: true` on read-only key).
  - MCP (`initialize` instructions, `tools/list` filtering, `tools/call` across all 13 tools for read-only, scoped writable, scoped read-only, and unrestricted keys).
  - Web `/web/account` creation form (both WebDAV and MCP forms, invalid scope, file-as-scope, invalid access, CSRF, reproof, rendered list display, `web::audit` passing).
  - Cross-user and cross-tenant isolation with restricted keys.
- **Documentation**:
  - Update `docs/dev/SURFACE.md` (auth & route descriptions for restricted app passwords).
  - Update `docs/admin/mcp.md` (document creating read-only / folder-scoped keys).

## 6. Left to the Builder

- Exact CSS spacing/alignment of the two new form fields inside `.ajout` in `static/app.css` (reusing existing `.champ` / `.ligne` classes so `web::audit` has zero unused CSS).
- Exact helper function factoring across `dav/write.rs`, `nc/notes.rs`, and `mcp/tools.rs` to keep code minimal and maintain module coverage floors.

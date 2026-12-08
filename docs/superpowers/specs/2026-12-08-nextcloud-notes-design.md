# Design: Nextcloud Notes API v1 & Per-User Notes Folder

Date: 2026-12-08
Status: Approved

## 1. Intent and Why

Users want to read, create, edit, organize, favorite, and delete Markdown/plain-text notes from the **Nextcloud Notes** mobile app (Android/iOS) and other clients speaking the Nextcloud Notes REST API v1, while keeping all notes as ordinary files in their Beastbox ZFS dataset (synced over WebDAV, editable in the web interface, backed up with ZFS snapshots/restic, and deleted through `.trash/`).

Production reverse-proxy logs (`Nextcloud-android/35.1.0` via Nextcloud Android SSO) confirmed the exact client traffic hitting Beastbox:
- `GET /ocs/v2.php/cloud/capabilities?format=json`
- `GET /index.php/apps/notes/api/v1/notes?pruneBefore=0`
- `POST /index.php/apps/notes/api/v1/notes?`
- `PUT /index.php/apps/notes/api/v1/notes/{id}?`

Each user should be able to choose which folder in their own space stores their notes from their `/web/account` page (and through the standard Notes API `/settings` endpoint), rather than imposing a fixed admin-only path. Notes are stored as Markdown (`.md`) files.

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Implement the **Nextcloud Notes REST API v1.3** (`/index.php/apps/notes/api/v1/notes`, `/notes/{id}`, `/settings`) and advertise `notes` in `/ocs/v{1,2}.php/cloud/capabilities`.
- Store notes as plain `.md` files inside the user's configured folder (default `Notes`).
  - Subfolders under the notes folder map directly to `category` (including nested categories such as `Work/Projects`).
  - Note `id` is Beastbox's persistent `oc:fileid` (53-bit `u64` derived from `user.beastbox.id` xattr).
  - Note `favorite` reads and writes the standard `oc:favorite` xattr so favorites stay in sync across Notes, WebDAV, and the web interface (`/web/favorites`).
- Store per-user `notes_path` in SQLite (`user` table), editable on `/web/account` (`POST /web/account/notes`) and via `PUT /index.php/apps/notes/api/v1/settings` (`fileSuffix` is fixed to `.md`).
- Preserve all Beastbox data-safety and security guarantees: atomic writes, xattr preservation, optimistic concurrency (`If-Match` -> `412`), ETag intent journal + ancestor propagation + index refresh, deletion to `.trash/`, ZFS quota (`507`), `read_only` / `min_free_bytes` (`503`), Capsicum compatibility, strict tenant/user isolation, zero new crate dependencies.
- Update `docs/dev/beastbox-plan.md` (§1) and `docs/dev/SURFACE.md` to document Nextcloud Notes API v1 as an explicit, bounded exception to "no third-party Nextcloud apps".

### Non-Goals
- **Notes API v0.2** (legacy/obsolete) and **API v1.4 attachments** (`POST/GET /api/v1.4/notes/{id}/attachment`) — v1.4 can be added incrementally later without breaking v1.3.
- **QOwnNotes server API (`qownnotesapi`)**: QOwnNotes already syncs local Markdown files via the Nextcloud desktop client over WebDAV.
- **Dedicated Notes web app**: Beastbox already provides `/web/edit/` with Markdown preview and `/web/favorites`.
- **Admin web UI or `beastbox.toml` toggle**: the folder path and suffix are per-user settings.
- **Auto-moving files when `notes_path` changes**: changing `notes_path` simply points the Notes API at the new folder; existing files remain untouched where they are.
- **Auto-pruning empty category folders**: deleting or moving the last note out of a subfolder leaves the subfolder in place (it may contain non-note files or be intentionally kept).

### Anti-Goals
- Triggering a full-dataset `UserIndex` build (~100k files) just to serve a user's notes folder (would violate §0.4 RAM and cold-latency budgets).
- Allowing `notes_path` to be empty (dataset root), absolute, a traversal, a hidden folder, or a reserved folder (`.trash`, `.beastbox-tmp`).
- Leaking a user's `notes_path` on unauthenticated `capabilities` requests, or exposing another user's/tenant's notes by `id`.
- Silently overwriting a modified note or permanently deleting a note bypassing `.trash/`.
- Adding any new dependency to `Cargo.toml`.

## 3. Approaches Considered

1. **Approach 1 (Chosen): API v1.3 over bounded `openat` subtree walk + SQLite per-user settings**
   - Walks only `<user_root>/<notes_path>/` using `Root` (`openat`, bounded depth/count/size) and persists `notes_path` on the `user` table in SQLite.
   - Trade-off: minimal attack surface, zero new dependencies, zero full-dataset index overhead, covers 100% of observed production traffic. Defers v1.4 image attachments.
2. **Approach 2: Approach 1 + API v1.4 attachments**
   - Adds multipart upload/download into `.attachments.<id>/` folders.
   - Trade-off: supports inline image upload from the Notes app, but adds multipart parsing, MIME/filename surface, hidden-folder WebDAV/trash edge cases, and significantly larger test/fuzz scope. Can be layered onto Approach 1 later if needed.
3. **Approach 3: Full `UserIndex` lookup + per-tenant `beastbox.toml` opt-in**
   - Uses `UserIndex` to list notes/resolve IDs and gates the feature behind a tenant config flag.
   - Trade-off: cold `GET /notes` forces indexing the entire user dataset (expensive RAM/I/O on 100k-file datasets), and adds admin config ceremony when the setting is meant to be user-controlled.

## 4. Constraints (Beastbox Rules)

- **Priorities (§0.1)**: data integrity > security > performance/memory > features.
- **No `unsafe` outside `src/fs/`**; clippy denies `unwrap`, `expect`, `panic`, direct indexing; no global state in `src/`.
- **Capsicum**: all disk operations go through `UserCtx::root()` (`Root`, relative `openat` with `O_RESOLVE_BENEATH | O_NOFOLLOW` and descriptor-based `extattr`).
- **SQLite (§4.1, §5)**: application state only (user preferences, never file metadata); every query lives in `src/db/mod.rs` and filters by `tenant_id` (enforced by the SQL audit test).
- **Web UI (§8, `CLAUDE.md`)**: server-rendered askama HTML, zero new JS, strict CSP (no inline script/style/handler), EN + FR translations in `src/i18n.rs`, real-template + CSS preview shown to the owner before committing/deploying.
- **No new crates**: use existing `serde` + `serde_json`.

## 5. Detailed Design

### 5.1 Database Schema (`src/db/mod.rs`)

Add a migration appending one column to `user`:
```sql
ALTER TABLE user ADD COLUMN notes_path TEXT NOT NULL DEFAULT 'Notes';
```

Add two tenant-scoped queries (passing the SQL audit):
- `Q_USER_NOTES_PATH_GET`: `SELECT notes_path FROM user WHERE tenant_id = ?1 AND user_id = ?2 AND active = 1`
- `Q_USER_NOTES_PATH_SET`: `UPDATE user SET notes_path = ?3 WHERE tenant_id = ?1 AND user_id = ?2 AND active = 1`

Expose `Db::user_notes_path(t, user) -> Result<Option<String>>` and `Db::user_set_notes_path(t, user, path) -> Result<bool>`.

### 5.2 Validation and Normalization Rules (`src/nc/notes.rs`)

- **`notes_path`**:
  - Trim surrounding ASCII whitespace and leading/trailing `/` characters.
  - Validate with `SafePath::new` (rejects empty string, `..`, `.`, `\`, control chars, reserved root components `.trash` and `.beastbox-tmp`, components > 255 bytes).
  - Additional rules: depth `<= 16` (`MAX_NOTES_PATH_DEPTH`), and **no path component may start with `.`** (prevents pointing at hidden folders like `.attachments` or `.git`).
  - Rejected values return `400 Bad Request` (API) or form error notice on `/web/account`.
- **`fileSuffix` (API `/settings`)**:
  - Always `".md"`. On `PUT /settings`, if `fileSuffix` is provided and differs from `".md"`, return `400 Bad Request`.
- **`category`**:
  - Empty string `""` means directly inside `notes_path`.
  - Non-empty: trim leading/trailing `/`; validate with `SafePath::new`; reject any component starting with `.` or reserved name; depth `<= 16` (`MAX_CATEGORY_DEPTH`), and combined depth of `notes_path` + `category` + filename `<= 32` (well under `SafePath::MAX_DEPTH = 64`).
  - Rejected values -> `400 Bad Request`.
- **`title` -> filename stem**:
  - Reading: filename without its `.md` suffix (case-insensitive suffix match).
  - Writing (`POST`, or `PUT` when `title` is provided):
    1. If `title` is missing or empty on `POST`, derive from the first non-empty line of `content` with leading `#` and whitespace stripped; if still empty, use `"New note"`.
    2. Normalize to NFC, replace `/`, `\`, and control characters (including newlines) with spaces (or drop control chars), collapse/trim surrounding whitespace, strip leading `.` characters (so no hidden file is ever created), strip Windows-hostile characters (`:`, `*`, `?`, `"`, `<`, `>`, `|`) to keep desktop sync safe across Linux/Windows/Android, and truncate to at most `200` UTF-8 bytes on a char boundary (leaving room for ` (99).md` within `MAX_NAME = 255`).
    3. If empty after sanitization (e.g., `"..."` or `"///"`), fallback to `"New note"`.
  - Collision resolution when creating or renaming to a different path: if `<stem><ext>` already exists, try `<stem> (2)<ext>` through `<stem> (99)<ext>` (skipping only if the target is the exact same file being updated). If all 99 slots are occupied -> `409 Conflict`.
  - Extension: `.md` on `POST`; keep the file's existing `.md` casing on `PUT` rename.

### 5.3 Filesystem Mapping, Timestamps, and Bounds

- **Recognized note files (metadata-only eligibility — designer call)**: regular files (`meta.is_file`) under `<user_root>/<notes_path>/` where:
  - Neither the file nor any ancestor inside `notes_path` starts with `.` (hidden items skipped).
  - File extension (case-insensitive) is `.md`.
  - File size `<= NOTE_MAX_BYTES` (`512 * 1024` bytes, matching `web::render::PREVIEW_MAX`).
  - Symlinks, FIFOs, binaries, images, non-`.md` files, and oversized files are silently ignored by the Notes API (never modified or deleted).
  - **Non-UTF-8 `.md` files (designer call)**: because eligibility is metadata-only, `GET /notes` can compute `collection_etag`, answer `304 Not Modified`, and handle `pruneBefore` without reading any file contents. When a non-UTF-8 `.md` file's content is actually read for serialization (`GET /notes` non-pruned or `GET /notes/{id}`), it is serialized with `content: ""`, `readonly: true`, `error: true`, `errorType: "not_utf8"` instead of being silently dropped (preventing `collection_etag` / `pruneBefore` drift and ghost IDs). `PUT /notes/{id}` on a non-UTF-8 file is refused with `415 Unsupported Media Type` so binary/legacy-encoded files are never corrupted.
- **Walk bounds and fail-closed overflow (§0.1, §0.4 — designer call)**:
  - Iterative (non-recursive) directory walk of `<notes_path>` only, capped at `MAX_NOTES = 2_000` notes, `MAX_DIRS = 500` folders, and `MAX_CATEGORY_DEPTH = 16`.
  - **Fail closed on overflow**: if `<notes_path>` exceeds `MAX_NOTES` or `MAX_DIRS`, return `503 Service Unavailable` with JSON `{"message":"Notes folder exceeds server limits."}` and log a warning. Never silently truncate `GET /notes`: Nextcloud Notes clients interpret any omitted ID as deleted on the server, so truncation would cause silent local data loss.
  - If `<notes_path>` does not exist on disk: `GET /notes` returns `200 OK` with `[]`, `GET/PUT/DELETE /notes/{id}` returns `404 Not Found`. `POST /notes` creates `<notes_path>` (and any missing `category` subfolders) iteratively with `Root::mkdir` inside `dav::write::journaled`.
  - If `<notes_path>` exists on disk as a regular file (not a directory): return `409 Conflict` with JSON error message.
- **`modified` timestamp and `pruneBefore` (designer call)**:
  - Expose `modified = meta.mtime.max(meta.ctime)` (Unix seconds) on every note and compare `pruneBefore` against this same `modified` value (`modified <= pruneBefore`).
  - Reason: `Root::set_favorite`, `Root::rename`, WebDAV `PROPPATCH oc:favorite`/`MOVE`, and `/web/favorite` update `ctime` without touching `mtime` (keeping WebDAV `etag::of(&meta)` stable so desktop clients do not re-download files). Using `max(mtime, ctime)` ensures favorite toggles, renames, and category moves from another device or the web UI are never dropped by `pruneBefore` syncs, while leaving WebDAV ETags untouched.
- **Note ETag (`note_etag`) and Collection ETag (designer call)**:
  - Beastbox's file ETag (`etag::of(&meta)`) intentionally excludes `favorite` and path so WebDAV sync stays stable.
  - Compute `note_etag(rel_path_in_notes, &meta)` as a truncated SHA-256 (16 bytes, 32 lowercase hex chars) of `("N", etag::of(&meta), rel_path_in_notes, meta.favorite as u8)`. This value is always emitted in the JSON `"etag"` field and used for `If-Match` validation on `PUT /notes/{id}`.
  - When `exclude` is non-empty on `GET /notes/{id}`, fold the canonical sorted `exclude` bitmask into the HTTP `ETag` response header (leaving JSON `"etag"` equal to `note_etag`), so a metadata-only `exclude=content` fetch cannot cause a false `304 Not Modified` on a subsequent full `GET`, while `PUT` with `If-Match: "<note.etag>"` still matches.
  - Collection ETag for `GET /notes`: truncated SHA-256 (16 bytes, 32 hex chars) over **all matched notes** for the active `category` filter (sorted deterministically by `(id, rel_path)`), hashing `("NL", category_filter, exclude_bitmask, prune_before_flag, id, note_etag, modified)`.
  - WebDAV's `etag::of(&meta)` is untouched.

### 5.4 HTTP Routes, Auth, Headers, and Capabilities

#### Routes (`src/http.rs` and `ROUTES`)
- `GET`, `POST` `/index.php/apps/notes/api/v1/notes`
- `GET`, `PUT`, `DELETE` `/index.php/apps/notes/api/v1/notes/{id}`
- `GET`, `PUT` `/index.php/apps/notes/api/v1/settings`

All routes are Group (b) authenticated:
- Require **app password** via `require_user(&app, &t, ip, &h)` (same Basic auth + rate limiting as WebDAV/OCS; human password refused with 401 without argon2; web session cookie ignored/refused).
- Unlisted methods return `405 Method Not Allowed`.
- Every Notes API response carries:
  - `X-Notes-API-Versions: 1.3`
  - `Content-Type: application/json; charset=utf-8` (except `304 Not Modified` which has no body)
  - `Cache-Control: no-store`
- **Body limits**:
  - `POST /notes` and `PUT /notes/{id}` accept raw `axum::body::Body` and read it *after* `require_user` up to `NOTES_BODY_MAX = 1024 * 1024` (1 MiB, enough for JSON-escaped 512 KiB content). Larger body -> `413 Payload Too Large`. (Unauthenticated callers never allocate a body buffer.)
  - `PUT /settings` uses the default 64 KiB body limit.
- **Proxy SSO exemption (`docs/dev/SURFACE.md`)**: add `/index.php/apps/notes/` to the list of machine-authenticated paths exempted from reverse-proxy SSO (e.g. Authelia).

#### OCS Capabilities (`src/nc/mod.rs`)
- `GET /ocs/v{1,2}.php/cloud/capabilities` remains publicly callable (never fails with 401 for anonymous probes).
- When an `Authorization` header is present, attempt `require_user(&app, &t, ip, &h)`:
  - If `Ok(u)`, load `notes_path` from SQLite for `(u.tenant(), u.user())` and emit `"notes_path": "<json-escaped>"`.
  - If absent or `Err(_)`, emit `"notes_path": null` (and invalid credentials still count against the IP rate limiter via `require_user`).
- Emit inside `capabilities`:
  ```json
  "notes":{"api_version":["1.3"],"version":"4.11.0","notes_path":"Notes"}
  ```
  (or `"notes_path":null` when unauthenticated).

#### Endpoint Specifications

**Note JSON object**:
```json
{
  "id": 123456789012345,
  "etag": "0123456789abcdef0123456789abcdef",
  "readonly": false,
  "content": "# Title\n\nBody",
  "title": "Title",
  "category": "Work",
  "favorite": false,
  "modified": 1796760000,
  "error": false,
  "errorType": ""
}
```
- `readonly`: `app.settings.read_only` (true when server is in read-only mode, else false).
- Error payloads: `{"message":"<generic error>"}` (never leaking disk paths or other tenants).

1. **`GET /index.php/apps/notes/api/v1/notes`**
   - Query params (parsed leniently; empty trailing `?` ignored):
     - `category=<str>`: exact match on note's `category` (if provided).
     - `exclude=<csv>`: comma-separated field names to omit from each note object (`etag`, `readonly`, `content`, `title`, `category`, `favorite`, `modified`, `error`, `errorType`; `id` is always kept; unknown names ignored).
     - `pruneBefore=<i64>`: for notes with `modified <= pruneBefore`, serialize only `{"id": <id>}` (avoiding file content reads for pruned notes).
     - `chunkSize=<usize>` and `chunkCursor=<usize>`: if `chunkSize > 0`, sort matched notes deterministically by `(id, rel_path)`, start at `chunkCursor` (default 0; out-of-range returns `[]`), take at most `chunkSize` items; if more remain, set response header `X-Notes-Chunk-Cursor: <next_offset>`.
   - `If-None-Match` (designer call): always emit the full-collection `ETag` (for the active `category`, `exclude` bitmask, and `pruneBefore`) in the HTTP response header, and honor `If-None-Match` -> `304 Not Modified` whenever `chunkCursor` is absent or `0` (including when `chunkSize > 0`). When `chunkCursor > 0` (continuation page), skip `If-None-Match`.
   - **Constant-memory streaming (§0.4 — designer call)**: pass 1 walks metadata only (`<= 2_000` entries, tiny RAM) to verify bounds, compute `collection_etag`, handle `304`, and select the requested slice; pass 2 streams the JSON array via `axum::body::Body::from_stream`, reading at most one note file (`<= 512 KiB`) into memory at a time so even 2,000 max-sized notes stay well inside Beastbox's 150 MiB RSS budget.
   - Response: `200 OK`, `ETag: "<collection_etag>"`, streamed JSON array.

2. **`GET /index.php/apps/notes/api/v1/notes/{id}`**
   - Parse `{id}` as `u64` (invalid -> `400 Bad Request`).
   - Locate note by `etag::fileid(&meta) == id` inside `<notes_path>/`. Not found -> `404 Not Found`.
   - Supports `exclude` and `If-None-Match` (`304 Not Modified`, using the HTTP response `ETag` with `exclude` folded when non-empty).
   - Response: `200 OK`, `ETag: "<http_etag>"`, JSON Note object.

3. **`POST /index.php/apps/notes/api/v1/notes`**
   - Check `dav::write::writable_tenant(&app, u.tenant())` -> `503 Service Unavailable` if read-only or below `min_free_bytes`.
   - Parse JSON body (`400 Bad Request` on malformed JSON):
     - `title: Option<String>`
     - `content: Option<String>` (default `""`; reject if `content.len() > NOTE_MAX_BYTES` with `413`)
     - `category: Option<String>` (default `""`; validated)
     - `favorite: Option<bool>` (default `false`)
     - `modified: Option<i64>` (optional Unix seconds, bounded like `dav::write::oc_mtime`; out-of-range/non-positive ignored)
   - Create missing `<notes_path>` / `<category>` directories iteratively with `Root::mkdir`, resolve collision-free filename, write atomically with `Root::writer` + `AtomicWriter::commit` with a create-only (`|old| old.is_none()`) precondition (assigning persistent `fileid` + SHA-1), set `favorite` xattr if `true`, all wrapped in `dav::write::journaled` and `UserIndex` refresh.
   - Quota exceeded (`ENOSPC`/`EDQUOT`) -> `507 Insufficient Storage`.
   - Response: `200 OK`, `ETag: "<note_etag>"`, JSON Note object. (HTTP `200` matches official Nextcloud Notes `NotesApiController::create`.)

4. **`PUT /index.php/apps/notes/api/v1/notes/{id}`**
   - Check `dav::write::writable_tenant` -> `503`.
   - Parse `{id}` as `u64` (`400`), parse JSON body (`400`), check `content` size `<= NOTE_MAX_BYTES` (`413`).
   - Find note with `fileid == id` inside `<notes_path>/` (`404` if missing).
   - Check `If-Match` header against current `note_etag` (if header is present and does not match -> `412 Precondition Failed`). Capture raw `etag::of(&meta)` for `AtomicWriter::commit`'s precondition closure to close TOCTOU windows against concurrent WebDAV writes.
   - If the existing file is non-UTF-8 -> refuse with `415 Unsupported Media Type`.
   - Apply only the fields present in the JSON payload:
     - Determine destination path if `title` or `category` was provided (creating category folder if needed, collision-free rename keeping existing `.md` casing).
     - If destination differs from source: move via `Root::rename(..., false, u.user())` (keeps `fileid` and xattrs).
     - If `content` (or `modified` with existing content) is provided: atomic write via `Root::writer` + `AtomicWriter::commit` with ETag precondition (copies xattrs including `fileid`, tags, `favorite`; updates SHA-1 and mtime).
     - If `favorite` is provided: `Root::set_favorite`.
     - Wrap all mutations in `dav::write::journaled` (covering both old and new parent directories when moved) and refresh `UserIndex`.
   - Response: `200 OK`, `ETag: "<new_note_etag>"`, updated JSON Note object.

5. **`DELETE /index.php/apps/notes/api/v1/notes/{id}`**
   - Check `dav::write::writable_tenant` -> `503`.
   - Parse `{id}` as `u64` (`400`).
   - Find note with `fileid == id` inside `<notes_path>/` (`404` if missing).
   - Move to `.trash/` via `Root::trash(&path, u.user())` wrapped in `dav::write::journaled` and refresh `UserIndex`.
   - Response: `200 OK` with JSON `""`.

6. **`GET /index.php/apps/notes/api/v1/settings`**
   - Return `200 OK`: `{"notesPath":"<path>","fileSuffix":".md","noteMode":"edit"}`.

7. **`PUT /index.php/apps/notes/api/v1/settings`**
   - Check `app.settings.read_only` -> `503`.
   - Parse JSON body (`400`): optional `notesPath`, optional `fileSuffix` (if present, must be `".md"`, else `400`), optional `noteMode` (validated as `"edit" | "preview" | "rich"` if present, ignored).
   - Validate `notesPath` (400 on invalid), update SQLite via `db.user_set_notes_path`.
   - Response: `200 OK` with updated settings JSON.

### 5.5 Web Account UI (`templates/account.html`, `src/web/mod.rs`, `src/i18n.rs`)

Add a **Notes** section (`<section id="notes" aria-labelledby="t-notes">`) to `/web/account`:
- Displays current `notes_path` (default `Notes`).
- Shows a plain status line indicating whether the configured folder currently exists in the user's files, or will be created on the first note (or a warning if a regular file already exists at that path or it exceeds limits).
- Explains in one line that notes are stored as regular Markdown (`.md`) files for the Nextcloud Notes mobile app and that changing the folder does not move existing files.
- Form `POST /web/account/notes#notes` with CSRF token:
  - Input `name="notes_path"` (text, `maxlength="255"`, required)
  - Submit button `Save`
- Handler `account_notes`:
  - Checks session + CSRF (`need_form`) and `app.settings.read_only` (`503`).
  - Uses the exact same `validate_notes_path` function as `PUT /api/v1/settings` (single source of truth).
  - On valid input: persists in SQLite and renders `/web/account` with `Notice::Notes(StatusCode::OK, "Notes folder saved.")`.
  - On invalid input: renders `/web/account` with `Notice::Notes(StatusCode::BAD_REQUEST, ...)` and keeps the current saved setting intact.
- Add `("POST", "/web/account/notes")` to `ROUTES`.
- Show a real rendered HTML+CSS preview of `/web/account` to the owner before committing/deploying.

### 5.6 Testing, Fuzzing, and Verification Plan

Per `docs/dev/TESTING.md` and `CLAUDE.md`:
1. **Unit tests (`src/nc/notes.rs`)**:
   - Boundary tests for `notes_path`, `category`, `title` sanitization (at/below/above 200 bytes, depth 16 vs 17, hidden segments, `.trash`/`.beastbox-tmp`, Windows chars, Unicode NFC, empty/punctuation-only titles, suffix allowlist).
   - `note_etag` stability and sensitivity (changes on content, mtime, title, category, favorite).
   - Collision suffixing `(2)`..`(99)` and `409` at 100.
2. **End-to-end tests through `http::router`**:
   - Capabilities authenticated (shows user's `notes_path`) vs anonymous (`null`) vs invalid auth (does not leak, rate-limited).
   - Full CRUD (`GET`, `POST`, `PUT`, `DELETE`), trailing `?` query strings (matching Android logs), `pruneBefore`, `exclude`, `category` filter, nested categories, `chunkSize`/`chunkCursor`.
   - `If-Match` match vs mismatch (`412`), `If-None-Match` (`304`) on both collection and single note.
   - Favorites sync: toggling `favorite` via Notes API reflects in WebDAV `PROPFIND oc:favorite` and `/web/favorites`, and vice versa.
   - Trash safety: `DELETE /notes/{id}` moves note into `.trash/`, restorable via WebDAV/web.
   - WebDAV interop: creating/editing/deleting a note renews ancestor folder ETags so WebDAV clients detect changes.
   - Refusals: human password -> `401` (no argon2), web session -> `401`, `read_only` -> `503`, oversized note/body -> `413`, non-note files ignored, non-UTF-8 `.md` files reported with `error: true` + `readonly: true` on `GET` and refused with `415` on `PUT`, `notes_path` pointing to a regular file -> `409`, folder exceeding `MAX_NOTES`/`MAX_DIRS` -> `503` (never silently truncated).
   - **Cross-user & cross-tenant isolation**: user B cannot read/update/delete user A's note by `id`, cannot see or alter user A's `notes_path`; tenant beta cannot access tenant alpha's notes (`404`/`421`).
   - Account UI: `GET /web/account` shows section, `POST /web/account/notes` updates setting (and reflects in `GET /api/v1/settings` and `capabilities`), rejects missing CSRF and invalid paths.
3. **Property & model-based tests (`proptest`)**:
   - Sanitizer invariants: arbitrary strings never produce invalid `SafePath`, hidden segments, or paths outside `notes_path`.
   - Model-based state test (`nc::notes_model`): random sequences of create, read, update (content/title/category/favorite), delete, list (`pruneBefore`, `category`, `exclude`), and settings changes checked against an in-memory model at every step, plus cross-tenant non-interference.
4. **Fuzz target (`fuzz/fuzz_targets/notes.rs`)**:
   - Fuzzes JSON request deserialization (`POST /notes`, `PUT /notes/{id}`, `PUT /settings`), query parser, and path/title/category sanitizers; registered in `fuzz/Cargo.toml`.
5. **Existing audits**:
   - Route tenant audit (`ROUTES`), SQL `tenant_id` audit, front-end CSP/no-inline audit, no-global-state audit all pass.

## 6. Left to the Builder

- Internal helper layout inside `src/nc/notes.rs` (directory walk iterator, JSON DTO structs, query parser).
- Exact English/French i18n phrasing in `src/i18n.rs`, matching existing Beastbox style.
- Reusing existing CSS classes in `templates/account.html` without adding new stylesheets or scripts.
- Exact ordering of the `#notes` section within `/web/account` (e.g., right after `#appareils` or `#langue`).

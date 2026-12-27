# MCP Tools v2 (Tags, Favorites, Trash, Bounded Grep) — Design

**Date:** 2026-12-27  
**Branch:** `feat/mcp-tools-v2`  
**Status:** Approved

## Goal

Extend Beastbox's stateless authenticated MCP endpoint (`POST /mcp`) with five zero-crate tools that reuse existing filesystem, trash, and index primitives while preserving every security boundary (tenant isolation, Capsicum `openat`, restricted app-token `read_only` / multi-folder scopes, read-only server / free-space checks, bounded memory/CPU/concurrency, no permanent deletion).

## Tools

| Tool | Kind | Visibility in `tools/list` | Summary |
|---|---|---|---|
| `files_set_tags` | Write | `!read_only` | Replace normalized tags on a file or folder (max 20 tags, 1–32 chars via `fs::normalize_tag`), refresh parent in index. |
| `files_set_favorite` | Write | `!read_only` | Set or clear the favorite flag on a file or folder, refresh parent in index. |
| `trash_list` | Read | `!scoped` | Paginated listing of `.trash/` (`slot`, `name`, `origin`, `deleted`, `by`, `isDir`, `size`). Never exposes permanent purge. |
| `trash_restore` | Write | `!read_only && !scoped` | Restore a 32-hex trash slot via `dav::write::restore` (preserves ETag journal, index refresh, `(restored)` conflict suffixes). |
| `files_grep` | Read | Always | Bounded literal text search across text files (editor's `Kind::Text` / `Kind::Markdown` + extensionless UTF-8 files passing `looks_text`). |

## Security & Bounds

1. **Zero new crates** (`Cargo.toml` / `Cargo.lock` untouched).
2. **Restricted app tokens (Lot 1 consistency)**:
   - `files_set_tags` and `files_set_favorite`: require `allows_write(Some(&path))` (refuses user root, scope roots, out-of-scope paths, and `read_only` keys with `403`).
   - `trash_list` and `trash_restore`: refuse `is_scoped()` with `403` (matching WebDAV `trashbin`: trash is account-wide and `trash_restore` may fall back to the user root). `trash_restore` also refuses `is_read_only()` with `403`.
   - `files_grep`: enforces `allows_read(path)` when `path` is given, or restricts index lookup to `u.scopes()` (`under` / `under_any`) when omitted.
   - `tools/list` filters out write tools for `read_only` keys and trash tools for `scoped` keys; `tools/call` enforces the same rules fail-closed.
3. **Server writability & concurrency**:
   - `files_set_tags`, `files_set_favorite`, and `trash_restore` check `dav::write::writable_tenant` (`503` when server is read-only or free-space reserve reached).
   - `files_set_tags` and `files_set_favorite` hold `tenant.write_lock(user)` while mutating xattrs and refreshing the index.
   - `files_grep` acquires a dedicated `app.mcp_grep` semaphore (2 permits, 2 s wait -> `503`).
4. **`files_grep` bounds (zero regex, zero ReDoS, zero binary I/O)**:
   - Literal query: 1..=200 chars, case-insensitive by default (`caseSensitive: bool`).
   - Candidate selection via in-memory index (with `Query.max_hits = Some(500)` and `Query.max_size = Some(1 MiB)`), filtered by `is_grep_candidate` (`Kind::Text | Kind::Markdown` or `no_extension`), plus optional filename `glob` (reusing `index::parse_glob` / `index::matches_glob`). If `path` directly names a file, scan that single file directly (without index).
   - Streaming read per file (bounded `BufReader` / chunked line scan) with strict caps:
     - `GREP_MAX_FILE_BYTES = 1 MiB` (checked on `open_file` `Meta::size` as well as index).
     - `GREP_MAX_TOTAL_BYTES = 16 MiB` total bytes read per call.
     - `GREP_MAX_FILES = 500` candidate files scanned per call.
     - `GREP_DEADLINE = 5 s` wall-clock cap per call.
     - `maxMatches`: default 50, max 200; `maxMatchesPerFile`: default 5, max 20.
     - Binary/non-UTF-8 rejection: first 4 KiB checked via `web::render::looks_text`, and any non-UTF-8 / NUL byte encountered stops scanning that file cleanly (never errors the whole call).
     - Line excerpts truncated cleanly on UTF-8 char boundaries around the match to at most 200 chars.
     - `truncated: true` whenever any bound (index `more`/`incomplete`, `maxMatches`, `GREP_MAX_FILES`, `GREP_MAX_TOTAL_BYTES`, `GREP_DEADLINE`, or `skippedLarge > 0`) stops full coverage.
5. **Fuzzing & Documentation**:
   - Extend `mcp::tools::fuzz_inputs` with all five new input structs.
   - Update `mcp::initialize` instructions, `docs/admin/mcp.md`, and `docs/dev/SURFACE.md`.

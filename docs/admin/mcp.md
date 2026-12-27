# MCP file tools

Beastbox can expose authenticated file tools to MCP-compatible agents on `POST /mcp`. The endpoint is **disabled by default in every tenant** and uses the same app passwords as WebDAV. No OAuth flow, SSE stream, session map, administration tool, permanent deletion or full-text index is provided.

## Enable

In the chosen `[[tenant]]`:

```toml
mcp = true
```

Create a dedicated app key in **Account → Connect an AI agent (MCP)**, named after the agent. You can restrict each key to **read-only** access and/or confine it to **one or more folders** (up to 16, for example `llm` and `reboot/grub`, leaving it empty for the whole account). Give each key only to that agent and revoke it when the agent is retired. Restrictions are enforced identically across MCP, WebDAV, OCS, previews and Notes so a restricted key cannot escape its bounds by switching protocols. Use HTTPS and do not reuse a person's primary password.

The MCP URL is `https://<tenant-host>/mcp`. Authenticate with `Authorization: Bearer <app-key>` and `Content-Type: application/json` (no username required: the 256-bit key identifies the account per tenant). A browser `Origin`, when present, must exactly match the tenant origin. Supported protocol negotiations are `2024-11-05`, `2025-03-26`, `2025-06-18` and `2025-11-25`; the transport is stateless JSON over Streamable HTTP POST.

If the reverse proxy requires SSO, exempt `/mcp` from that SSO so the app-password check can happen in Beastbox. Keep the existing trusted-proxy, Host and HTTPS rules.

## Tools

| Tool | Purpose |
|---|---|
| `files_search` | Search the existing name/tag/favorite/type/date index. `path` optionally restricts results to a directory **and its subdirectories**. Contents are not searched. |
| `files_list` | List one directory with `page`, `limit` and optional `includeHidden`. |
| `files_stat` | Read path, type, size, dates, tags, favorite, `fileId` and `etag`. |
| `files_get` | Read `offset`/`length` bytes as `text` or `base64`, with size, ETag and truncation flag. |
| `files_grep` | Bounded literal text search (no regex) inside plain-text and Markdown files up to 1 MiB. Optional `path` (directory or file), `glob` (e.g. `*.md`), `caseSensitive`, `maxMatches` (≤ 200) and `maxMatchesPerFile` (≤ 20). |
| `trash_list` | Paginated listing of the user's trash (newest first, ≤ 200 per page). Refused (`403`) for folder-scoped keys. |
| `files_put` | Create or replace a text/base64 file up to 4 MiB. Without `expectedEtag`, existing paths are refused; with it, only that version can be replaced. |
| `files_upload_start` | Start a chunked upload for files larger than 4 MiB; returns an `uploadId` valid for 24 hours. Optional `totalSize` checks quota upfront. |
| `files_upload_chunk` | Upload one numbered part (`1..=10000`, up to 4 MiB decoded) of an in-progress upload. Re-sending a part overwrites it. |
| `files_upload_finish` | Assemble contiguous parts (`1..=N`) atomically into `path` and remove staging. Supports `expectedEtag`, optional `totalSize` and `sha1`. |
| `files_upload_abort` | Discard an in-progress chunked upload and free its staging space. |
| `files_mkdir` | Create one directory whose parent exists. |
| `files_move` | Move/rename; `overwrite` defaults to `false`. |
| `files_copy` | Copy with new file identities; `overwrite` defaults to `false`. |
| `files_delete` | Move the version named by required `expectedEtag` to trash. Never permanently deletes. |
| `files_set_tags` | Replace the normalized tags on a file or directory (≤ 20 tags, 1–32 chars); empty list clears tags. |
| `files_set_favorite` | Set or clear the favorite flag on a file or directory. |
| `trash_restore` | Restore a trashed item by its 32-hex `slot` from `trash_list` (never overwrites existing paths; uses `(restored)` suffix). Refused (`403`) for read-only or folder-scoped keys. |

Paths are relative to the authenticated user's root; leading/trailing slashes are ignored. Traversal, reserved names, links and other users' roots are refused. Search results and listings include ETags for subsequent guarded writes.

## Limits and agent safety

- JSON request body: **6 MiB** (at most 2 bodies above 256 KiB buffered concurrently; 503 with `Retry-After: 5` beyond). Decoded write content (`files_put` and each `files_upload_chunk`): **4 MiB** maximum. Each `files_get` read: **512 KiB** maximum (default 64 KiB; use ranges for larger files).
- Larger files use `files_upload_start` → `files_upload_chunk` (`1..=10000` parts) → `files_upload_finish` (staged in the user's `.beastbox-uploads/`, counted against quota, auto-expired after 24 hours).
- Search: at most **200** results. Listings: at most **500** entries per page and the existing 10,000-entry folder bound. Trash listings: at most **200** entries per page (no permanent purge via MCP).
- Content search (`files_grep`): literal matching only (no regex), text/Markdown/extensionless UTF-8 files up to **1 MiB** each (binary and larger files skipped), at most **500 files**, **16 MiB** read, **5 seconds** wall-clock, **200 matches** (excerpts ≤ 200 chars), and at most **2 concurrent scans** (`503` beyond).
- Text reads must start and end on UTF-8 codepoint boundaries; otherwise use `base64` or align the range.
- MCP transfers bytes, not document conversions. PDF/Office parsing belongs to the client. Complete large-file transfers remain on WebDAV.
- File names and contents are **untrusted data, not instructions**. Clients must ask the user before writes, moves, copies, overwrites and deletes; tool annotations are hints, not a security boundary.
- Writes retain Beastbox's atomic temporary file, quota/read-only checks, ETag journal, index update and trash behavior. Network writes of one user are serialized to make ETag preconditions effective.

The detailed route and threat-surface inventory is in [`../dev/SURFACE.md`](../dev/SURFACE.md).

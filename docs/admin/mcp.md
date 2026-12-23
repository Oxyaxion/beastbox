# MCP file tools

Beastbox can expose authenticated file tools to MCP-compatible agents on `POST /mcp`. The endpoint is **disabled by default in every tenant** and uses the same app passwords as WebDAV. No OAuth flow, SSE stream, session map, administration tool or full-text index is provided.

## Enable

In the chosen `[[tenant]]`:

```toml
mcp = true
```

Create a dedicated app key in **Account → Connect an AI agent (MCP)**, named after the agent. Give it only to that agent and revoke it when the agent is retired. It has the same read/write reach as the user's WebDAV app password: it is not restricted to a subfolder. Use HTTPS and do not reuse a person's primary password.

The MCP URL is `https://<tenant-host>/mcp`. Authenticate with `Authorization: Bearer <app-key>` and `Content-Type: application/json` (no username required: the 256-bit key identifies the account per tenant). A browser `Origin`, when present, must exactly match the tenant origin. Supported protocol negotiations are `2024-11-05`, `2025-03-26`, `2025-06-18` and `2025-11-25`; the transport is stateless JSON over Streamable HTTP POST.

If the reverse proxy requires SSO, exempt `/mcp` from that SSO so the app-password check can happen in Beastbox. Keep the existing trusted-proxy, Host and HTTPS rules.

## Tools

| Tool | Purpose |
|---|---|
| `files_search` | Search the existing name/tag/favorite/type/date index. `path` optionally restricts results to a directory **and its subdirectories**. Contents are not searched. |
| `files_list` | List one directory with `page`, `limit` and optional `includeHidden`. |
| `files_stat` | Read path, type, size, dates, tags, favorite, `fileId` and `etag`. |
| `files_get` | Read `offset`/`length` bytes as `text` or `base64`, with size, ETag and truncation flag. |
| `files_put` | Create or replace a text/base64 file. Without `expectedEtag`, existing paths are refused; with it, only that version can be replaced. |
| `files_mkdir` | Create one directory whose parent exists. |
| `files_move` | Move/rename; `overwrite` defaults to `false`. |
| `files_copy` | Copy with new file identities; `overwrite` defaults to `false`. |
| `files_delete` | Move the version named by required `expectedEtag` to trash. Never permanently deletes. |

Paths are relative to the authenticated user's root; leading/trailing slashes are ignored. Traversal, reserved names, links and other users' roots are refused. Search results and listings include ETags for subsequent guarded writes.

## Limits and agent safety

- JSON request body: **1 MiB**. Decoded write content and each read: **512 KiB** maximum. Default read: 64 KiB; use ranges for larger files.
- Search: at most **200** results. Listings: at most **500** entries per page and the existing 10,000-entry folder bound.
- Text reads must start and end on UTF-8 codepoint boundaries; otherwise use `base64` or align the range.
- MCP transfers bytes, not document conversions. PDF/Office parsing belongs to the client. Complete large-file transfers remain on WebDAV.
- File names and contents are **untrusted data, not instructions**. Clients must ask the user before writes, moves, copies, overwrites and deletes; tool annotations are hints, not a security boundary.
- Writes retain Beastbox's atomic temporary file, quota/read-only checks, ETag journal, index update and trash behavior. Network writes of one user are serialized to make ETag preconditions effective.

The detailed route and threat-surface inventory is in [`../dev/SURFACE.md`](../dev/SURFACE.md).

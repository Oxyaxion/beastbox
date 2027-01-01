# Release notes

One entry per release, newest first. Each release is a `vX.Y.Z` tag; the tag annotation repeats its entry. Sections:
**Before upgrading** (anything that needs action or that clients will notice), then Changed, Added, Fixed, Security. Details are
in `git log vX.Y.Z-1..vX.Y.Z`.

## 0.22.0 — 2027-01-02

### Added
- **Optional Prometheus and VictoriaMetrics metrics listener** (`config`, `metrics`, `http`, `dav`, `index`, `fs`, `main`): disabled by default; add a `[metrics]` section with a private `listen` address and explicit TCP `allowed_peers` allowlist (`X-Content-Type-Options: nosniff`; see `docs/admin/installation.md` and `beastbox.example.toml`). Exports HTTP request counts and latency histograms by operation/status class, app credential, connection and storage/write refusals, loaded search index stats, bounded and cached aggregate dataset usage (failing closed on incomplete totals), and process resource usage.

### Changed
- **CI and documentation** (`.github/workflows/`, `.pr_agent.toml`, `README.md`, `docs/admin/installation.md`, `docs/dev/`): pinned `actionlint`, resolved `zizmor` and `shellcheck` findings, enforced English PR Agent reviews, documented `[metrics]` configuration and surface, and noted possible breaking changes before 1.0 in `README.md`.

### Fixed
- **Folder snapshot version timestamps** (`fs`, `web`): for folders carrying `beastbox.etag`, `Root::list_versions`, `Root::restore_snapshot_dir`, and directory ZIP version downloads now use `max(mtime, ctime)` so distinct snapshots with nested changes show distinct dates instead of repeating the folder's stale `mtime` (files and folders without an ETag keep raw `mtime`, and `dedup_key` is unchanged).
- **Release script version matching** (`scripts/github-release.sh`): fixed separated version string matching.

### Security
- **Slow-body DoS mitigation, protected share title hiding, and OCS IO error sanitization** (`http`, `web`, `nc`, `templates`): added a body-rate guard and per-IP connection slot caps, hid the title on password-protected share pages until unlocked, and sanitized OCS IO error responses.

### Tests
- Added unit, property (`version_mtime_property`, metrics histogram/render properties, deterministic `host_resolution`, body-rate guard and IP-slot properties), router-level end-to-end, and CLI tests, plus coverage floors and fuzz prefix checks for `metrics`.

## 0.21.0 — 2026-12-29

### Before upgrading
- No database migration. ZFS snapshot versions are disabled by default per tenant; to enable them, set `snapshots = true` in the tenant's `[tenants.<name>]` section and grant the jail the permissions needed to mount `.zfs/snapshot` on demand (see `docs/admin/installation.md` and `docs/admin/backup.md`).

### Added
- **Browse and restore past versions from ZFS snapshots** (`config`, `fs`, `web`): per-tenant `snapshots = true` opt-in. Users can browse read-only ZFS snapshots per file or folder directly from the web interface (compact scrollable date picker, without exposing snapshot names), download past file versions or dated folder ZIP archives, restore a file or folder as a collision-safe dated copy (`YYYY-MM-DD HH-MM`, separate `(2)`/`(3)` suffixes), or replace a live file (moving the current file to the trash first with a `Deleted by restoration` label and a fresh identity while the live file keeps its identity, tags and favorite; restoring from trash stays clean with `(restored)`, `(restored 2)`). Directory restores are copy-only with a size/free-space warning and mandatory confirmation.
- **GitHub Actions CI and PR review workflows** (`.github/workflows/ci.yml`, `.github/workflows/pr-agent.yml`, `scripts/check-private.py`): private-term hygiene check, Rust format/supply-chain/JS checks, FreeBSD 15 VM tests (`scripts/check.sh --pr`: clippy, geiger, tests, fuzz seeds, coverage floors, 500-case proptests, litmus) on Ready PRs, and PR-Agent review on opened/ready PRs or manual `/review`/`/improve` commands.

### Changed
- **Documentation** (`README.md`, `docs/admin/installation.md`, `docs/admin/backup.md`, `AGENTS.md`): expanded `README.md` (`What it does` and `Strengths`), documented ZFS snapshot jail permissions, and moved working rules to `AGENTS.md`.

### Fixed
- **MCP `files_grep` per-file truncation flag** (`mcp`): exceeding `maxMatchesPerFile` now sets `truncated: true` (while exact `maxMatchesPerFile` hits remain `truncated: false`).
- **Cross-scope abandoned upload purge** (`dav::upload`): scoped app keys no longer trigger account-wide `expire_uploads` when starting a chunked upload.
- **Snapshot version deduplication and storage errors** (`fs`, `web`): deduplicates folder versions on `dir_etag` as well as mtime and file versions on recorded `sha1` as well as size and mtime, scans up to 1,024 snapshot entries to keep the newest 64, and maps quota/full-disk restore errors to `507 Insufficient Storage`.

### Security
- Reserved `.zfs` in `SafePath`, Capsicum-safe snapshot traversal with `O_RESOLVE_BENEATH` / `O_NOFOLLOW`, session-only snapshot routes with CSRF, write locking, ETag propagation and index refresh, and `persist-credentials: false` with redacted paths in CI hygiene.

### Tests
- Added unit, property, end-to-end (including cross-user, cross-tenant, read-only, low-space, and busy-disk), and Capsicum capability-mode CLI tests on real ZFS snapshots (`src/fs/snapshots.rs`, `src/web/tests_dirs.rs`, `tests/cli.rs`), plus regression tests for `files_grep` per-file truncation and recorded-SHA-1 snapshot deduplication.

## 0.20.0 — 2026-12-27

### Before upgrading
- **Database migration** (adds `app_token.read_only` and `app_token.scope`, defaulting to full read-write access for all existing keys), applied at first start. A copy is written first next to the database (`*.vN-<time>.bak`). An older binary refuses the migrated database: to go back, restore that copy.

### Added
- **Restricted app passwords** (`db`, `auth`, `dav`, `nc`, `mcp`, `web`): app keys created from **Account** (both rclone/WebDAV and MCP forms) can now be limited to **read-only** access and/or confined to **one or more folders** (up to 16 canonical folders, with dynamic `+`/`−` inputs in the web UI and a single-field fallback without JavaScript). Restrictions are enforced uniformly across WebDAV (files, `PROPFIND` permissions, `SEARCH`, chunked uploads isolated by scope xattr in `.beastbox-uploads/`, trashbin), `/index.php/core/preview`, OCS shares and capabilities, Notes API (`readonly: true` and `PUT /settings` `403`), and MCP (`initialize` instructions, `tools/list` filtering, `tools/call` `403`).
- **MCP metadata, trash, and bounded content search tools** (`mcp`, `index`, `http`):
  - `files_set_tags` and `files_set_favorite` (write tools, `write_lock`, `writable_tenant` `503`, immediate index refresh, normalized/deduplicated tags up to 20 per item).
  - `trash_list` (paginated ≤ 200) and `trash_restore` (reuses `dav::write::restore`, ETag journal, `(restored)` conflict suffixes; no permanent deletion via MCP; hidden and refused `403` for folder-scoped keys).
  - `files_grep`: bounded literal text search (no regex, zero new crates) across plain-text, Markdown, and extensionless UTF-8 files up to 1 MiB (binary and oversized files skipped and reported, ≤ 500 files, ≤ 16 MiB total read, 5 s deadline, UTF-8-safe excerpts ≤ 200 chars, max 2 concurrent scans via `mcp_grep`, optional `path` and `glob`, full multi-scope enforcement).

### Changed
- **Account page layout** (`/web/account`): detached the three device/software connection disclosures (QR code, rclone/WebDAV, MCP) from the **Connected devices** card into a dedicated **Connect a device or software** section below it, matching the visual hierarchy of the other account settings.
- **Dependencies & bench builds**: updated crate dependencies and added `BEASTBOX_VERSION` support for test-bench release binaries (`scripts/vm.sh release-binary`).

### Fixed
- **Mixed file/folder NFC collision in `copy_tree` / `restore_from`** (`fs`): when a source directory contains both a file and a folder that normalize to the same NFC name (e.g. `é.txt` and `e\u{301}.txt`, caught by `fuzz_restore`), the colliding second entry is now skipped and counted instead of aborting the copy with `IsADirectory`.

### Security
- Fail-closed parsing of persisted token scopes and `read_only` flags, prefix-safe scope boundary matching (`mcp` never matches `mcp2`), scope-root protection against rename/delete/overwrite, cross-scope upload chunk isolation via `user.beastbox.scope` xattr, input length caps before tag/glob normalization, and linear-time ASCII case-insensitive matching in `files_grep`.

### Tests
- Added unit, property (`auth::tests::token_access_rules_hold`), JS (`tests/js/scopes.test.mjs`), DB upgrade, WebDAV/upload/OCS/Notes/preview/MCP restriction and isolation tests, MCP metadata/trash/grep boundary tests, and a dedicated coverage floor (`mcp/grep.rs >= 95%`) in `scripts/check.sh`.

## 0.19.2 — 2026-12-24

### Added
- **Chunked file uploads in MCP** (`files_upload_start`, `files_upload_chunk`, `files_upload_finish`, `files_upload_abort`): allows AI agents to upload files larger than 4 MiB in numbered parts (`1..=10,000`, up to 4 MiB decoded per part, out-of-order and idempotent retries supported) by reusing Beastbox's `.beastbox-uploads/` WebDAV v2 staging, 24 h expiration, quota checks, `heavy_io` assembly cap, `expectedEtag` preconditions, optional `totalSize`/`sha1` verification, ETag journal and search index refresh. Server-generated `mcp-<32-hex>` upload identifiers stay isolated from WebDAV client uploads.

### Changed
- **Higher single-shot MCP write limit** (`mcp`): raised `files_put` decoded content limit from 512 KiB to **4 MiB** and `POST /mcp` JSON-RPC request body limit from 1 MiB to **6 MiB** (`files_get` remains capped at 512 KiB per ranged read). Large bodies (> 256 KiB) are bounded to 2 concurrent requests via a dedicated `mcp_large` semaphore (`503` with `Retry-After: 5` beyond), raw request buffers are dropped before tool dispatch, and oversized `Content-Length` headers fail fast with `413`.

### Fixed
- **Missing chunked upload assembly status** (`dav::upload`): `MOVE <id>/.file` on a nonexistent upload folder now returns `404 Not Found` instead of `409 Conflict` (which remains reserved for a missing destination parent folder).

### Tests
- Added MCP boundary, concurrency and streaming tests (`mcp::tests::large_body_limits_and_concurrency`), end-to-end chunked upload, precondition, SHA-1, abort, read-only, quota and cross-user/cross-tenant isolation tests (`mcp::tests::chunked_upload_end_to_end_edges_and_isolation`), and a new MCP fuzz corpus seed (`fuzz/corpus/mcp/seed-upload.json`).

## 0.19.1 — 2026-12-23

### Fixed
- **~30 s post-login latency on cold index** (`web`, `index`): sidebar starred folders no longer trigger a synchronous full-tree index build on every page render. `side_of` now reads the index non-blockingly (`Indexes::try_search`) and falls back to an asynchronous `<details open data-src="/web/favs">` fragment when the index is cold, switching back to inline rendering (`data-loaded`) once warm.
- **Concurrent cold index builds**: `Indexes::warm` now coalesces concurrent cold builds asynchronously per user (across `/web/search`, `/web/favorites`, `/web/favs`, `/web/activity`, `/index.php/f/`, `/index.php/core/preview`, WebDAV `SEARCH`, and MCP `files_search`) so waiting requests do not tie up `blocking_threads`, and `UserIndex::build` no longer holds the index write lock during disk I/O.

### Changed
- **Faster cold index builds** (`fs`, `index`): `DirReader::next_with_tags` skips unused folder ETags and recorded SHA-1 sums and uses a single stack-buffered `extattr_list_fd` fast path to avoid `extattr_get_fd` calls on absent attributes; `UserIndex::build` now walks subfolders in parallel (`BUILD_WORKERS = 8`, bounded descriptors, Capsicum-safe).
- **Less aggressive index eviction** (`index`): raised `IDLE` from 15 minutes to 1 hour and updated `slot.last` on `Indexes::refresh` so active WebDAV writes keep the index warm.
- **Resizable sidebar, tighter tree indentation and wider desktop layout** (`web`): added a keyboard-accessible drag handle (`role="separator"`, double-click / `Home` / `Escape` to reset, width persisted in `localStorage` without flash), folder `title` tooltips, tighter centered tree guide indentation, fluid default sidebar width (`clamp(19rem, 20vw, 26rem)`), full-width `main` aligned with the top bar, and wider content caps (`84rem`) on Search, Trash and Shared links.

### Tests
- Unit, boundary, concurrency, failure and tenant/user isolation tests (`fs::tests::xattr_index_flags_fast_path_and_overflow`, `index::tests::try_search_is_non_blocking_and_respects_staleness`, `index::tests::parallel_build_deep_wide_and_capped`, `index::tests::warm_coalesces_concurrent_builds_and_refresh_keeps_alive`, `web::tests::cold_sidebar_does_not_build_index_and_favs_fragment_isolated`), fixed the empty-search false positive in `search_by_name_and_tag`, added `/web/favs` to `ROUTES`, `SURFACE.md` and `unreadable_home`, and added JS behavior tests for sidebar resizing (`tests/js/sidebar.test.mjs`, `tests/js/theme.test.mjs`).

## 0.19.0 — 2026-12-23

### Added
- **Optional MCP file tools** on `POST /mcp`, disabled by default per tenant (`mcp = true`): `Authorization: Bearer <app-key>` authentication (resolved per tenant from the 256-bit key's unique HMAC, no username required), same-origin browser checks, stateless JSON-RPC (protocol versions `2024-11-05` through `2025-11-25`), recursive directory-scoped index search with documented filter syntax (`is:fav`, `tag:`, `type:`, `after:`, `before:`, globs), listings/stat/ranged reads, and create/replace/mkdir/move/copy/trash-delete tools. Writes reuse WebDAV's atomic, quota, ETag, journal and index paths; network writes of one user are serialized. No new crate, OAuth, SSE, administration, permanent deletion or full-text index. See `docs/admin/mcp.md`.
- **Account UI for MCP** (`/web/account`, shown only when `mcp = true`): dedicated **Connect an AI agent (MCP)** disclosure displaying the tenant's `/mcp` endpoint URL and generating a one-time ready-to-paste `mcpServers` JSON config (`Authorization: Bearer <key>`) alongside the revocable device entry in Connected devices.
- **Multi-word ancestor folder search** (`index`): multi-word queries can now match words split across parent folders and the entry name (e.g. `photo 2026` matches `Photos/2026`), ranked after direct name matches and requiring at least one word in the entry name itself.

### Changed
- Dev/test dependencies now build with `opt-level = 2` (local crate and release unchanged). Cold A/B measurements in `VALIDATION.md`: targeted tests ran 1.9–19.6× faster, with a 73 % slower first build and about 0.1 GiB more target disk.

### Security
- `DELETE` now honors `If-Match`/`If-None-Match`; MCP deletion and replacement require the expected ETag (case-insensitive hex). Browser `Origin`, protocol-version headers, JSON bodies, tool arguments, cross-user/tenant access, human-password/session/Basic refusal and read-only mode are covered by end-to-end, property, fuzz and mutation tests.

### Tests
- Full release campaign (`scripts/vm.sh ci --long`): 468 Rust tests (453 library, 2 binary, 13 CLI on real ZFS datasets), 30 audited web pages, both Clippy builds, supply-chain gates, coverage floors, 3,000-case property runs, all 12 fuzz targets, `litmus` WebDAV compliance and mutation testing on the full `v0.18.0..v0.19.0` diff.

## 0.18.0 — 2026-12-09

### Before upgrading
- **Database migration** (adds `user.notes_path`, defaulting to `Notes`), applied at the first start. A copy is written
  first next to the database (`*.vN-<time>.bak`). An older binary refuses the migrated database: to go back, restore
  that copy.

### Added
- **Nextcloud Notes REST API v1.3** (`/index.php/apps/notes/api/v1/notes`, `/notes/{id}`, `/settings`) and `notes`
  capability advertising in `/ocs/v{1,2}.php/cloud/capabilities`: compatible with the Nextcloud Notes Android app and
  QOwnNotes. Notes are plain `.md` files stored inside each user's configured Notes folder (subfolders map to
  categories), with `oc:favorite` xattr shared with WebDAV and the web UI, `ETag` / `If-None-Match` (`304`) /
  `If-Match` (`412`), `pruneBefore`, `category`, `chunkSize`/`chunkCursor`, `exclude`, streaming JSON listing, bounded
  iterative `openat` traversal (`2,000` notes / `500` folders / `16` category levels / `512 KiB` per note, fail closed
  `503`), and deletion via `.trash/`.
- **Per-user Notes folder setting on `/web/account`** (`POST /web/account/notes`): each user can choose their own Notes
  folder path (e.g. `Notes` or `Dossiers/Notes`, synced with `GET`/`PUT /settings` in the Notes API); changing the path
  never moves existing files.

### Changed
- **Full-width Markdown file previews** (`static/app.css`): removed the `52rem` width cap on `.md` frames so Markdown
  previews use the full content column on wide screens, matching plain-text and PDF previews.

### Security
- Updated `serde` (`serde`, `serde_core`, `serde_derive`) from yanked `1.0.229` to `1.0.230`.

### Tests
- Unit, filesystem, boundary, and property tests (`nc::notes::unit_tests`, `nc::notes::fs_tests`,
  `notes_sanitizers_never_escape_or_panic`), model-based proptest (`nc::notes_model::notes_follow_the_model`), `notes`
  fuzz target with corpus seeds and `fuzz_seeds` replay, end-to-end router tests (`http::tests::notes_*`,
  `web::tests::account_notes_folder_form_and_api_sync`) including cross-user, cross-tenant, read-only, session/token
  separation, and `nc/notes.rs` coverage floor (`93 %`).
- Additional thumbnail boundary tests in `nc::thumb::tests` (grayscale L8, progressive and CMYK JPEGs, bad TIFF magic,
  zero-sized and out-of-bounds GIF frames).

## 0.17.2 — 2026-12-08

### Added
- **Client thumbnails for PNG, WebP and GIF** (`/index.php/core/preview` and `nc:has-preview`): extends thumbnail
  generation beyond JPEG using pure-Rust `image-rs` decoders (`png`, `image-webp`, `gif`, all `forbid(unsafe_code)`),
  bounded at 64 MiB read and 32 MiB decoded before allocation, with alpha channels composited onto white and EXIF
  orientation preserved.

### Fixed
- **Thumbnail bursts returning 503**: `/index.php/core/preview` now looks up the file, checks supported formats and
  handles `If-None-Match` (`304 Not Modified`) before acquiring a `THUMB_CONCURRENCY` slot, so bursts of unsupported
  files (e.g. videos or PDFs from Nextcloud Android) or cached thumbnails no longer starve JPEG/PNG decoding.
- **Reverse proxy documentation**: updated the nginx example (`docs/admin/installation.md`, `docs/dev/SURFACE.md`) with
  upstream `keepalive_timeout 10s` (strictly below Beastbox's 20 s `HEADER_TIMEOUT` to avoid 502 on `POST /login/code`
  and `PROPFIND`), aligned upload/download timeouts (`60s`), 256 KiB streaming body buffer and targeted gzip.

### Security
- Updated `serde_json` to `1.0.157` (addresses `RUSTSEC-2026-0649`, `RUSTSEC-2026-0650`, `RUSTSEC-2026-0659`) and
  `pin-project-lite` to `0.2.19` (yanked `0.2.17`).

### Tests
- Unit tests for PNG (RGB, RGBA, Grayscale, GrayscaleAlpha), WebP (RGB, RGBA), GIF (full and offset sub-frames), alpha
  compositing, truncations and oversized header rejection (`nc::thumb::tests`); end-to-end tests for PNG/WebP/GIF
  previews and `app.thumbs` saturation regression (`http::tests::client_thumbnails`); `thumb` fuzz target extended to
  all four decoders.

## 0.17.1 — 2026-12-05

### Changed
- **Starred items pinned first in folder listings**: starred folders, then starred files, now appear at the very top of
  their folder before other folders and files, regardless of the active sort key or direction and before pagination.
  Public share links ignore the owner's personal stars.
- **Visual separation in list and grid views**: pinned rows and cards carry a light golden tint and a golden divider
  between favorites and the rest of the folder (omitted when all or no items are starred).
- **Instant reorder on star toggle**: clicking the star button in a folder listing immediately re-sorts the listing,
  refreshes the sidebar's starred folders, and restores keyboard focus to the moved item; `/web/favorites` keeps the
  in-place toggle for easy undo while refreshing the sidebar.

### Tests
- Property test (`favorite_order_is_total`) for total ordering with favorites across all sort keys and directions.
- End-to-end tests (`favorites_pinned_first_in_folder`, `favorites_visual_markers_list_and_grid`) covering all sort
  keys/directions, list and grid views, pagination and `?voir=`, public share isolation, cross-user and cross-tenant
  isolation, and separator boundary states; JS behavioral tests (`tests/js/star.test.mjs`).

## 0.17.0 — 2026-12-04

### Before upgrading
- **Database migration** (three indexes), applied at the first start. A copy is written first, next to the database
  (`*.vN-<time>.bak`). An older binary refuses the migrated database: to go back, restore that copy.
- **Paths are limited to 64 levels.** Deeper folders already on disk are no longer reachable through Beastbox; look
  for them first. Nothing is deleted.
- **Duplicate or malformed `X-Real-IP` is refused (400)**: check that the reverse proxy sets it once.
- `blocking_threads` defaults to 16 (was 4); a value in the configuration is kept.
- The known-device mark (`__Host-bbknown`) now depends on the password: each device gets a new one at its next
  sign-in. Until then the exemption from the account lock does not apply to it.
- Copies, chunked upload assembly and ZIP downloads share 2 slots; when they stay busy, the server answers 503.

### Changed
- `GET` on files and thumbnails answers 304 to a matching `If-None-Match`; downloads are sent in 256 KiB chunks.
- A link's last access is recorded at most once an hour.
- New logo; the sign-in windows no longer show the logo and the name.
- Faster file listings, trash lookups, ZIP and database reads.

### Fixed
- **Search index deadlock** between a search and the cleanup of inactive indexes.
- **Database purge in capability mode**: SQLite keeps temporary data in memory, as it cannot create files there.
- A failed single sign-on return no longer uses up its sign-in attempt; simultaneous provider lookups are merged.
- The page's referrer policy now matches the HTTP header (`same-origin`).

### Security
- **Capsicum**: rights of the data roots, journals and listening socket are reduced (`cap_rights_limit`). The Casper
  network helper starts before any key, secret or database is opened.
- **Read-only mode and the disk reserve** now also apply to web writes and upload deletion.
- **Failure table flooding**: when the address table is full, an unblocked address is evicted, never a blocked one.
- The known-device mark changes with the password and is given only after a complete sign-in.
- The start of single sign-on refuses blocked addresses.
- Deep folders no longer exhaust the stack (iterative removal, depth cap); a decoded thumbnail is capped at 32 MiB.

### Tests
- `web::guard` split out, so session, CSRF and reproof rules are mutation tested; coverage floors for every module.
- Page audit: any referrer `<meta>` must be `same-origin`. First fuzz seeds for `oidc_url` and `oidc_provider`.

## 0.16.3 — 2026-11-25

### Before upgrading
- **Turning on two-step verification on an `optional` tenant now asks the reproof** (your password, or a recent sign-in
  under 5 minutes for single sign-on accounts — checked before showing the QR code). Turning it on ends every other web
  session of the account in the same database transaction.

### Changed
- `Referrer-Policy` is now `same-origin` instead of `no-referrer`: still zero referrer sent to any other origin, while
  same-origin forms on older browsers/WebViews without `Sec-Fetch-Site` (and on plain-HTTP test benches) now send the
  real `Origin` header instead of `Origin: null`.
- Account page: renamed the app-token creation button and confirmation to “Create an app key” / “App key created.”,
  added a “Cancel” link on the 2FA QR setup card, and boxed the manual TOTP setup key (`.cle-totp`) for readability.

### Fixed
- **Oversized password/code inputs in “Connected devices”** (QR code and rclone/WebDAV forms): scoped the `.ajout`
  flex rule to `.ajout .ligne input` so vertical `.champ` fields keep normal height.

### Security
- **Login Flow v2 CSRF**: `POST /index.php/login/v2/flow/{token}` now requires same-site origin (`web::from_another_site`)
  and the session's `csrf` token before checking the reproof, closing same-site/subdomain CSRF against fresh SSO
  sessions and preventing forced logouts of stale SSO sessions.
- **Account existence non-enumeration on `/login`**: unknown valid-syntax usernames now mirror the 10-failures / 15-min
  lockout in a separate bounded table (`by_unknown`, 4,096 entries, evicting unblocked noise first, fail-open on lock
  poisoning) so `429` vs `401` no longer reveals whether an account exists while fake names can never lock real
  accounts.
- **Two-step enrollment reproof and atomic session revocation**: `POST /web/account/2fa/confirm` now requires `Reproof`
  (preventing a stolen session from binding an attacker's phone on `optional` tenants) and revokes other web sessions
  atomically inside the `totp_enable` transaction.
- **Per-account password failure limits outside `/login`**: `reproof`, `change_password` and `totp_manage` now enforce
  and record per-account password failures across IPs while keeping the owner's known-device exemption
  (`__Host-bbknown`, preventing anonymous `/login` spam from locking out the owner); activation links with an existing
  password enforce per-link failure limits (`by_link`).

### Tests
- Login Flow v2 CSRF (missing/wrong token, `same-site`/`cross-site`/`Origin` refusals, stale SSO session not logged
  out, HTML audit coverage); `by_unknown` unit boundary tests (`>=`/`<`, eviction priority, poisoned lock fail-open),
  property test across duplicate names, and E2E non-enumeration test; `totp_confirm` reproof, DB transaction rollback
  atomicity (`refuse DELETE session`), and SSO freshness check in `totp_start`; cross-IP per-account lockout,
  known-device exemption, direct `change_password`/`totp_manage` recording, and activation `by_link` non-DoS tests;
  `Referrer-Policy: same-origin` check; 2FA cancel link and app-key wording checks.

## 0.16.2 — 2026-11-23

### Fixed
- **Sign-in refused from every browser** ("This form must be sent from this site's own page"). The server sends
  `Referrer-Policy: no-referrer`, so browsers send `Origin: null` on our own forms, and 0.16.1 refused `null`. Now
  `Sec-Fetch-Site`, set by the browser and not forgeable by a page, decides alone when present; `Origin` is used only
  by browsers that do not send it, and `null` is still refused there. Sign-in, activation links and share link
  passwords are all concerned.

### Tests
- The header pair a real browser sends (`Sec-Fetch-Site: same-origin` with `Origin: null`) signs in; a property test
  of the rule (`Sec-Fetch-Site` decides alone; without it only this site's `Origin` passes).

## 0.16.1 — 2026-11-22

### Before upgrading
- **A new app password asks your password again** (Account page, mobile QR code, Login Flow confirmation). An account
  bound to single sign-on without a password gives its two-step code instead, or signs in again if it has none.
- **The Login Flow confirmation page** now shows which software asks and from which address, with a warning: only
  authorize a connection you started yourself, a moment ago.
- **No more passwords from the administrator: activation links.** `user add` creates an account **without a password**
  and prints an activation link (single use, 24 hours) where the person chooses one; `user passwd` removes the
  password and prints such a link (standard input is no longer read); on a tenant that requires two-step
  verification, the phone is bound from that link too, and `user 2fa-reset` prints one. Send each link to its person
  only.
- **On a `required` tenant, an account without two-step verification can no longer set it up with its password
  alone**: it waits for a link (`user 2fa-reset --tenant T NAME`), which asks its current password and the phone's
  code. Accounts that already have it are not affected.
- The links use the tenant's `public_base_url` (new, in `[[tenant]]`), otherwise `https://` + its first exact host;
  a tenant with wildcard hosts only needs `public_base_url`.
- The project is now on Codeberg (https://codeberg.org/Modulus/beastbox), under the **AGPL-3.0-or-later** license; the
  test report is at https://modulus.codeberg.page/beastbox/.

### Changed
- Sign-in failures from IPv6 are counted per /64 (one subscriber or machine), also for the Login Flow's per-address
  limit.
- An account bound to single sign-on manages its two-step verification with its code alone (it has no password).

### Security
- **Login Flow consent phishing**: a link received from someone else, opened while signed in, could hand a permanent app
  password to the sender's client in one click, past the second step. The page now names the client and its address,
  warns, and asks the password (or code) again.
- **Session to permanent access**: a stolen web session could create an app password; it now needs the password again.
- **Tenant-wide lockout**: one IPv6 /64 could fill the failure limits of a whole tenant; an OIDC flow cookie could be
  replayed for 10 minutes (one back-channel call each). Failures are now counted per /64 and each flow signs in once.
- Share link cookies and CSRF tokens are compared in constant time.
- **First phone bound by whoever has the password** (two-step verification required): the setup page let the first
  person signing in with the password bind their own phone. A first phone is now bound only from an activation link.
- **Sign-in closed for everyone by a crowd of failures**: 100 wrong passwords per minute on any names closed the form
  (and the single sign-on return) for the whole tenant; a full table of addresses refused every new address; a full
  Login Flow table refused every new client. Now: no tenant-wide limit, but 10 failures per 15 minutes per **existing**
  account — not on a device that already signed in to it (a mark set after a right password) —; a full address table
  lets unknown addresses through (the other limits still bound them); a full Login Flow table drops its oldest pending
  flow.
- **Login CSRF**: a page on another site could sign the visitor's browser into the attacker's account. A sign-in, an
  activation or a share link's password posted from another site is now refused (`Sec-Fetch-Site`, `Origin`).
- **Login Flow confirmed twice at once** (double click, two tabs): two app passwords were created, one of them handed
  to nobody. The first confirmation now takes the flow; the other creates nothing.

### Tests
- The reproof rule; app passwords refused without or with a wrong password, the address limit, the other tenant; the
  Login Flow page (origin, warning, escaping, limit); single sign-on accounts (recent sign-in, code, two-step
  verification without a password); an OIDC flow used once; IPv6 per /64 (property test); constant-time equality
  (property test); revoking an app password: own only, with the form token, refused at once on WebDAV and OCS;
  a Login Flow confirmed twice at once gives one app password; wrong passwords on a share link never count against
  another link; a link limited to one download serves exactly one of 16 simultaneous requests (checked to fail when
  the limit is not enforced by the database); activation links: reading consumes nothing, single use (and two
  submissions at once), dead links all answer the same, a weak or mismatched password or a wrong code keeps the link,
  an account with a password must give it (limited per address), single sign-on accounts bind only a phone, sessions
  end, a disabled account's link waits; the setup page no longer binds a phone; the CLI prints the links with the
  tenant's address and refuses before creating anything when there is none; failures on made-up names never close
  the form; an attacked account is locked but still opens on a known device; forms posted from another site are
  refused; a full Login Flow table drops its oldest pending flow, never a confirmed one; a full address table no
  longer locks new addresses out; `user passwd` refuses malformed and unknown names.

## 0.16.0 — 2026-11-22

### Before upgrading
- **Hidden files** (name starting with `.`) are **no longer shown** in the web list, grid and tree by default; the new
  "Show hidden files" link shows them (remembered a year per browser). WebDAV, sync clients, search and public share
  links still see everything.
- **Page size**: 50 entries per page by default (was 500); sizes offered 20, 50, 100, 500, 1000, from 21 entries. A
  remembered 200 falls back to 50. Public share listings keep 500.
- **Moving onto a taken name** (Move dialog and drag and drop) now succeeds under the next free name (`Photos (2)`,
  `a (2).txt`) instead of failing; nothing is ever overwritten.

### Added
- **Sort by type**, and a **Sort menu** in both the list and the grid (the grid had no sort): name, size, modified,
  type, tags, both directions. Type: folders, then image, video, audio, pdf, doc, sheet, md, text, json, code, archive,
  others; then extension, then name.
- After a move or a copy, the message says where it went: `« Photos (2) » moved to B.` — the name opens the
  destination with the item marked, the destination is a link.
- **Spring-loaded tree folders**: while dragging, a closed folder of the tree held 0.7 s opens.
- **Files with no extension** (`README`, `hosts`, `.bashrc`) are shown and edited when their content is plain text
  (UTF-8, no control character but tab and line ends).

### Changed
- Drag and drop moves through the Move dialog's form (one rule, the same message); the page reloads to show it.

### Fixed
- Dragging a folder or a file towards the tree no longer makes Chrome offer a split view (the drag carried the link's
  URL).

### Security
- Saving a file with no extension checks its current content again: a binary file is never replaced by text.
- The move/copy message's `to` and `name` parameters are checked like any path: a hostile value gives no link.

### Tests
- End to end: sort by type in both views (menu state, links keeping the view, unknown key), hidden files (list, grid,
  tree, cookie, `voir=`, a hidden folder by its address), page sizes and the 20/21 boundary, a move onto a taken name
  (numbering, identity kept, refusals, the message and its links, hostile values), the drag-and-drop form, text files
  with no extension (eight kinds of content, a binary never replaced); each with the other tenant.
- Property tests: the type order is total with folders first; hiding removes exactly the dot names; a move lands at the
  first free name and overwrites nothing; plain-text detection.
- JavaScript (`node --test`): the drag-and-drop form, following a folder moved under a new name, spring-loaded timers.

## 0.15.0 — 2026-11-20

### Before upgrading
- **Single sign-on may now be used in production**: the owner's human security review is done (plan §12.5).
- On a tenant with `second_factor = "provider"`, `two_factor = "required"` and no password door (`password_login`
  off), accounts without a Beastbox TOTP are **no longer sent to the TOTP setup**: the provider's `amr` is the second
  factor. With `password_login = true` the setup is still required (a password session stays possible).
- A tenant answering on several hosts: `GET /login/oidc` on a host other than the `redirect_uri` base first redirects
  to the base host.
- Calendar and contacts (CalDAV/CardDAV) are out of scope: Radicale runs beside Beastbox (plan §14, J6 dropped).

### Fixed
- **Trash**: "Empty the trash" and the per-item "Delete permanently" buttons did nothing with JavaScript on. A hidden
  `required` "I confirm" box blocked the submit before the confirmation dialog, without any message. The server
  still refuses an unconfirmed purge.
- **OIDC**: `client_secret_basic` form-encodes the client id and secret before base64 (RFC 6749 §2.3.1); a secret with
  `: % + & =` was refused by the provider.
- **OIDC**: on a tenant with several hosts, a sign-in started on another host always failed (the `__Host-` flow
  cookie lived on the host the provider does not return to).
- **OIDC**: `second_factor = "provider"` on a required tenant sent accounts without a local TOTP to its setup.

### Security
- The Casper back channel connects without blocking: the channel's lock is no longer held while an unreachable
  provider address times out (every OIDC sign-in waited behind it); the connection is awaited with its own timeout.
- A missing or forged OIDC flow cookie or `state` counts against the sender's address only, no longer in the
  tenant-wide limit, which a few addresses could fill to close every sign-in of the tenant.
- A failed discovery fetch is remembered 30 s (the `Retry-After`): an anonymous request no longer opens a
  back-channel connection each time the provider is down.

### Tests
- Every commit now also runs `cargo machete` (unused dependencies), `cargo vet --locked` (supply chain: imported
  audits, 29 audited and 118 exempted at the baseline), `cargo geiger` (crates using `unsafe` must be listed in
  `docs/dev/unsafe-crates.txt`), and `cargo deny` refuses a new duplicate crate. About 25 s more.
- `bench-report.py check-names`: a test named as the proof of a security rule or a model must exist (the 0.14.0
  report listed `login_flow_asks_the_code`, renamed, as missing).
- The front-end audit refuses a `required` field inside `.nojs` on every page.
- Regression tests: provider second factor on a required tenant, start on another host, discovery failure kept,
  forged cookies and the tenant limit, Basic encoding (the mock provider decodes as RFC 6749 says), Casper
  connection awaited (success and closed port).
- `scripts/vm.sh rebuild` works again (old host keys forgotten, `ram` after the `ztest` pool).

## 0.14.0 — 2026-11-19

### Before upgrading
- **Single sign-on** is new and stays **disabled in production until the human security review** (plan §12.5):
  a tenant only changes by adding `[tenant.oidc]`. On such a tenant the web sign-in form is **gone** — the
  provider is the only way in — unless `password_login = true` keeps a local form for a break-glass account.
  An account is bound to a provider identity by the administrator (`user add --oidc`, then `user oidc-link`),
  never by name or at first sign-in; linking clears that account's password and ends its sessions, and
  `beastbox user passwd` is the way back (identity removed).
- **Clients** (desktop, mobile) now confirm a Login Flow through the browser's login page, which carries the
  single sign-on button: an account without a password can connect a device. The confirmation page no longer
  asks for a username and a password.
- Coverage floors are measured on the product only (test-only files no longer count) and include the new
  modules, `fs/casper.rs` among them.

### Added
- **Single sign-on (OIDC)** per tenant, optional (`[tenant.oidc]` in the configuration; design
  `docs/dev/oidc-proposal.md`, plan `docs/dev/oidc-implementation-plan.md`). Authorization code flow + PKCE
  S256, `id_token` checked (TLS is the trust anchor, ADR-5), identities bound to accounts by the
  administrator only (`user add --oidc`, `user oidc-link`). The back channel goes through the Casper
  `system.net` service of the base system (`libcasper`, a forked child, nothing to install), limited to the
  configured destinations (ADR-6).
  Routes `GET /login/oidc` and `GET /login/oidc/callback` (public, the callback inherits the login's rate
  limit), SSO button on the login page. On a tenant with a provider the Beastbox password form is gone
  (`password_login = true` keeps it for a break-glass account): the provider is the only way in, and the
  account's own TOTP, when it has one, is asked after. Disabled in production until the human security review.
  `[tenant.oidc] public_base_url` sets the base of `redirect_uri` when TLS does not end on 443 (its host
  must be one of the tenant's hosts; the base still comes from the configuration only). The CA bundle and
  the client secret are read once at startup, before Capsicum.

### Fixed
- The **Login Flow v2** confirmation page works for an account without a password (single sign-on): an anonymous
  browser is sent to `/login` with the flow as its return address (`/index.php/login/v2/flow/<token>` joins the login
  allowlist), and a signed-in browser only has to authorize, which creates the app password. It used to ask for a
  username, a password and a code, which a linked account can never give — the desktop client could not connect.

### Security
- A drop link now respects `min_free_bytes`: a guest could fill the space reserve that every signed-in write keeps free.
  Below the reserve the drop is refused with 503, as WebDAV writes are.

### Tests
- Coverage is measured on the product only (files made of tests no longer count; the capability-mode glue
  `isolation`, which needs `cap_enter()`, is excluded too), in regions and lines; floors
  raised, including `auth/oidc.rs` ≥ 98 %, `auth/oidc_net.rs` ≥ 82 %, `web/oidc.rs` ≥ 95 %.
- New end-to-end tests: refusals and limits of the forms and client APIs, database, disk and password-worker failures, clean
  stop on SIGTERM. OIDC: the full flow against a mock provider (real TLS), every refusal, the rate limit,
  the back-channel failures (broken discovery, unreachable or non-TLS endpoint, oversized body), RFC 9207
  `iss`, `client_secret_post`, TOTP pending session; the real Casper service (channel, limits, allowlist, a local
  connection); a property for the one-door rule (no credential opens a tenant that delegates its sign-in); two
  tenants with a provider sharing an issuer; the Login Flow through the login page.

## 0.13.0 — 2026-11-18

### Before upgrading
- **Two-step verification** is per tenant: `two_factor = "off" | "optional" | "required"` (default `optional`). Nothing
  changes for an account that never turned it on; in an `off` tenant the pages offer nothing, but a user who has it may
  keep or drop it.
- A password set by the administrator (`user add`, `user passwd`) must be replaced at the first sign-in; accounts created
  before this release are not marked.
- **Password policy**: a chosen password is refused below `min_password` (default 12, never under 10) and when it is weak
  (see Added). Generated passwords are never refused.
- `beastbox user list` gains two columns (2fa, active/disabled) and speaks English.

### Added
- **Two-step verification (TOTP, RFC 6238)**: QR code and key to enroll, 10 single-use recovery codes shown once, new
  codes or turn off from the account page (password and code required; turning off is refused when the tenant requires
  it). `beastbox user 2fa-reset` removes it for an account.
- **Copy and duplicate**: "Duplicate" in the selection bar, "Copy here" in the "Move or copy…" dialog; a copy never
  replaces anything (`name (2).ext`), gets its own identity, and a copy failing midway goes to the trash; WebDAV `COPY`
  gets both.
- **`beastbox user disable` / `enable`**: a disabled account cannot sign in and its web sessions end; its devices and
  public links stop (a link answers 404) while its files stay.
- **Password policy** (`min_password`, default 12): a chosen password is refused when shorter, when it holds the account
  or tenant name, has fewer than 4 distinct characters, is a run of the alphabet, digits or a keyboard row, or equals
  the current one; each refusal has its own message.
- First sign-in with a password received from the administrator opens only the welcome page: the received password and
  the new one twice; success ends every session of the account.

### Changed
- The row's button opens the move **or copy** dialog and is named so.

### Security
- The waiting session of a sign-in that needs a code reaches `/login/code` only; a time step works once (enforced in
  SQL); wrong codes are limited to 5 per account per 15 minutes, all addresses combined; the secret is sealed with the
  tenant key and the recovery codes are stored as digests.
- The gates come in the same order everywhere the owner reaches a page (web, Login Flow, `/web/welcome`): code, password
  change, setup required by the tenant. Until they are passed, the Login Flow connects no device (403) and the browser
  WebDAV answers 401.
- Public links and devices require an active account.

### Tests
- `tests/cli.rs`: the real `beastbox` binary on real ZFS datasets, judging every command by its exit code, its output
  and its effect, with the other user and the other tenant untouched.
- Copy and duplicate end to end (taken names, folders, repeated duplicates, a move into the same folder, a folder into
  itself, no or missing destination, no CSRF, another tenant); a copy failing midway; name generator unit test and
  proptest.
- The untested behaviours of chunked uploads, client trash, client search and the configuration; user isolation inside a
  tenant as a property (`alice_never_touches_bob`: WebDAV, traversal, pages, OCS, links, thumbnails); two-step
  verification and the forced password change (`src/web/tests_totp.rs`).
- Coverage 93.9 → 94.3 %; floors raised (total 94 %) and set for the modules above.
- Release gates: `scripts/release.sh` measures everything before tagging (the version change undone on failure);
  `check.sh --long` gives the HTTP fuzz target 10 minutes on 3 workers, keeps its logs and stops on a crash, and
  mutation testing sees new files. This campaign's numbers are in `VALIDATION.md`.

## 0.12.5 — 2026-11-17

### Before upgrading
- **White is the default theme**: everyone who never chose a theme sees it (also without JavaScript and on the public
  link pages). Green stays available in Account › Appearance.
- Scripts and the stylesheet are now revalidated on every load (ETag, `no-cache`): a new version shows at once after an
  upgrade, no hard refresh needed from now on. Icons are kept a day.
- Manifest **format 2** (SHA-1 and nanoseconds of each file); format 1 is still read.

### Added
- **`beastbox restore --from DIR --path P [--to Q]`**: copies a file or folder back from a snapshot or any folder, at its
  place if gone, otherwise next to it; never overwrites; a partial copy goes to the trash. **`rescan --readers N`**
  (1 to 8): contents proven by several readers. After a restore by file copy, rescan proves the content and keeps
  identity and ETag, so desktop clients neither re-download nor create conflicts.
- **Search with wildcards** on the whole name: `*.md`, `rapport-202?.pdf`, combined with words and filters.
- **Folder links open at the item**: from a search result, a favorite, a recent file card, a shared link or the link
  history, the folder opens at the page holding the item, marked and scrolled to (`?voir=<name>#vise`, no script).
- **Drag and drop**: a checked item carries the whole selection; every folder of the left tree is a target, and tree
  folders can be dragged; a compact label (stacked, "+N") beside the pointer keeps the target visible.
- **Rename in the selection bar** when exactly one item is checked.
- **Text size** in Account › Appearance: Normal, Large, Larger (100, 112.5, 125 %), the whole page growing with it.
- **Phones**: one-line top bar (search and menu buttons, the links in a native popover), size and date under each name,
  44 px touch targets, 16 px text and form fields (no iOS zoom on focus), recent files as a carousel.
- Key **P** opens the preview panel on the focused, selected or first file; Markdown editor: "Preview" toggles; links in
  the recent activity and link history (file and folder, only while they exist).

### Changed
- Wider pages (132rem), no width cap on the details page and the editor; left tree 19rem; preview panel 40 % of the
  screen on large screens.
- One folder link everywhere (search, starred, trash, recent activity, shared links): the parent's own name, cut at 25
  characters, the full path as a tooltip, styled like the links of "Your shared links".

### Fixed
- Recent activity ran off the screen on phones (the carousel's column grew to every card side by side).
- A hidden button stayed visible (`hidden` lost to `button { display: inline-flex }`); the selection bar wrapped its
  last button (fixed at `left: 50%` with no width).
- The selection bar and the logo flashed at every page change (script mode set late; icons revalidated each time).
- Back to an untouched editor reopened it instead of the details page; an upgraded script stayed hidden an hour behind
  the cache.
- Manifest apply writes the identity last (an error no longer leaves an item out of reach of later rescans); restored
  names ending with a dot keep it.

### Security
- Manifest fields are bounded when parsed (tags normalized and capped, trash fields 4 KiB): a manifest planted in the
  dataset can no longer make an attribute too large to read back, which broke labels and the trash for the whole tree.
- Search patterns are bounded (64 characters, linear matching with one backtrack point, fixed parts filtered first).

### Tests
- New: front end audit of every rendered page (HTML, accessibility, CSP, CSRF, unused CSS, dangerous JS); fuzz oracle
  "never access without credentials" and tenant isolation property test; glob boundaries and a proptest against the
  recursive definition (fuzz `query` covers patterns); `?voir` end to end (page bounds, grid, hostile name, other
  tenant) and a proptest of the page chosen; folder label cut; drag and drop rules under `node --test` (optional in
  `check.sh`) and `theme.js` run on a fake page; static cache policy.
- Front end tests check behavior, never CSS or JS text (layout is checked on previews); mutation testing covers the core
  (not page rendering), on the diff since the last tag.
- Release campaign on the bench host: 179 tests and 13 JavaScript rules pass; the 10 proptests at 3,000 cases; fuzz 60 s per
  target, no crash (about 4.5 million inputs); 75 core mutants: 3 missing tests found and added, the other survivors in
  the fuzz harnesses or equivalent (`VALIDATION.md`).

## 0.12.0 — 2026-11-16

### Before upgrading
- New dependency `qrcode` 0.14.1 (MIT or Apache-2.0, `svg` feature only: no dependency, no `unsafe`).

### Added
- **Connect the mobile app with a QR code** (Account page, "Connect the mobile app (QR code)"): the Nextcloud Android and
  iOS apps scan it from their login screen ("Scan QR code") and connect without typing a password. Each QR code holds a
  new app password that is **gone after 10 minutes if unused**, kept once used (then revocable like any device); a new
  QR code cancels the previous one not used yet, so it can be shown again to reconnect a phone. Shown once, never cached.

### Tests
- `qr_password_waits_ten_minutes_for_its_first_use`, `qr_code_for_the_mobile_app` (CSRF, `no-store`, shown once, one
  pending code), `qr_login_reads_back` (proptest: the code reads back as the apps read it). Checked with the Android app
  on the bench. Fuzz `http` with the new route: about 186,000 requests in 10 minutes, no crash.

## 0.11.1 — 2026-11-16

### Added
- **"Open in the browser" from the clients** (`/index.php/f/<fileid>`): the item is looked up among the signed-in user's
  own files and shown in the web interface (a file's page, a folder's listing). Without a session, through the login,
  which brings the user back to it.

### Security
- The login's return address only accepts `/index.php/f/<digits>`: it can never send anyone to another site
  (property-tested).

### Tests
- `open_in_browser_from_a_client` (login and back, file, folder, unknown item, other tenant, five hostile return
  addresses), `login_return_is_always_local` (proptest); fuzz `http` with the new route (about 195,000 requests in
  10 minutes, no crash); long runs before the release: 3,000 sequences for each of the three proptest tests (WebDAV model,
  client links model, login return), no divergence.

## 0.11.0 — 2026-11-16

### Before upgrading
- Two database migrations (automatic at startup, backup copy first): link options (read and upload, label, note, hidden
  download) and the owner's actions in the link history.
- New key file per tenant, `keys/<tenant>.links.key`, created at startup: **links created before 0.11 stop working**
  (recreate them). Back it up with the rest of `state_dir`; a copy of `state_dir` gives access to every live link
  (`docs/admin/backup.md`).
- `beastbox user passwd` now ends the account's web sessions (devices stay connected).
- WebDAV `MOVE`/`COPY` onto the same path answers 403 (was 204), as RFC 4918 and Nextcloud.

### Added
- **Links from the clients** (Windows, macOS, Android; iOS untested): create, list, change and revoke public links through
  Nextcloud's sharing API, the same links as the web page; "shared" icon in the clients (`oc:share-types`).
- **Link options**, from the clients and the web page: **read and upload** for a folder (the guest sees it and adds files,
  never changes nor deletes one; taken names get a suffix), **label**, **note to the guest** (shown on the link's page),
  **hidden download** (files the browser can show open in it, no archive, the rest is not served; a deterrent only).
- Link history: **link created** and **link revoked**, from the web page or a client.
- `proptest` model-based tests, now required for every feature (plan §10): WebDAV and client links.

### Changed
- Sharing window: the options that let visitors send files are folded under a warning; wider window.
- Guest pages: one centered column, the name first, "Powered by Beastbox" at the bottom; public pages (login, links,
  errors, device login) no longer show the version.
- A permission a client asks for is never refused: it is mapped to the closest access, never above what was asked (a
  file's "editing" gives read only).

### Fixed
- `MOVE`/`COPY` of a subfolder **onto its own parent** with `Overwrite: T` trashed the whole parent, source included, then
  failed (found by the WebDAV model test; nothing was lost, everything was in the trash).
- A client sending a modification time beyond year 9999 (`X-OC-Mtime`) made its folder unlistable (found by fuzzing); web
  date rendering also bounded.
- Android could not read the sharing answers (it expects XML, and a 32-bit link identifier).

### Security
- Dedicated link key (renewable alone, `docs/admin/backup.md`); a token is only accepted if it derives from the current key.
- Changing a password ends the account's web sessions: a stolen session does not survive it.

### Tests
- `client_share_links` (OCS end to end, JSON and XML), `client_links_follow_the_model`, `webdav_follows_the_model`,
  `renewed_link_key_ends_old_links`, `password_change_ends_web_sessions`, `public_pages_hide_the_version`,
  `far_dates_never_panic`, `absurd_dates_never_panic`, an ancestor overwrite case in `fs`.
- Fuzz `http`: 3 runs of 10 minutes (about 145,000, 145,000 and 120,000 requests), no crash after the date fix; the 3 inputs
  that crashed are kept in the corpus.

## 0.10.0 — 2026-11-16

### Before upgrading
- The server now runs in Capsicum capability mode (FreeBSD): the kernel must have `CAPABILITY_MODE` (in `GENERIC` by
  default; `sysctl kern.features.security_capability_mode` gives 1). Nothing to configure.
- On shutdown, SQLite can no longer delete `app.db-wal` and `app.db-shm`: they stay next to the database and are
  reused at the next start.

### Security
- **Capsicum capability mode**: once the data roots, database, journals and listening socket are open, `serve` calls
  `cap_enter()`. From then on the kernel refuses any path, outgoing connection, new process or access to other
  processes (`ECAPMODE`), even if the server is compromised (e.g. through the JPEG decoder or the XML parser). The
  data the process already holds (every tenant's root, the database) stays reachable: Capsicum limits the escape, not
  a logic flaw. Rights per descriptor (`cap_rights_limit`) come next.

### Tests
- `serves_in_capability_mode`: in a child process in capability mode, opening `/etc/passwd` is refused, and MKCOL,
  PUT, GET, PROPFIND, thumbnail, MOVE, DELETE, trash listing and 3000 SQLite transactions (past the WAL checkpoint)
  work. Checked on the bench: phone photo and its thumbnail, 1 GB chunked upload from the Windows client.

## 0.9.0 — 2026-11-16

### Before upgrading
- Database migration (automatic at startup): drop links count their files (`drop_files`). Files dropped before the
  upgrade are not counted.
- New setting `drop_max_files` (500 per link by default).
- A client that sends nothing for 60 s in the middle of a request body is now cut (the write in progress is thrown
  away, as for any interrupted upload). Sync clients resume their uploads.

### Security
- **Slow uploads**: every request body must send a byte at least every 60 s, whatever reads it (WebDAV, chunked
  uploads, drop links, forms). Before, a client trickling bytes held a connection forever, and 256 of them blocked the
  server for every tenant.
- **Drop links**: at most 4 drops at once per link and 16 in all (beyond: 503 at once, the connection is freed); at
  most `drop_max_files` files per link (a failed drop gives its file back), so empty files cannot flood the folder.
- **Dropped names cleaned** so that every client of the owner can sync them and nothing is disguised: characters
  forbidden on Windows (`: * ? " < > |`) replaced by `_`, bidirectional controls removed (`facture‮fdp.exe` displayed
  as `facture.pdf`…), trailing dots and spaces removed, Windows device names (`CON`, `nul.txt`, `COM1`…) prefixed
  with `_`. Hidden names stay refused.

### Tests
- `drop_links_are_bounded` (names on disk, guest cut after 60 s in virtual time, file count given back, limit),
  `stalled_upload_is_cut` (WebDAV), `drop_slots_are_bounded_and_given_back`, `drop_names_and_suffixes` extended.
- New fuzz target **`http`**: arbitrary requests on the real router (WebDAV, chunked uploads, trash, search, drop and
  read links, previews, Login Flow, web pages with session and CSRF): no panic, never a 500, nothing written outside
  the data roots. The `headers` target also checks the cleaned drop names: it found one defect, fixed
  (`docs/dev/VALIDATION.md` §8).

## 0.8.0 — 2026-11-16

### Before upgrading
- Behind an SSO, also exempt `/index.php/core/preview` on the proxy (the clients authenticate it with their app password).
- Sync clients now see `nc:has-preview` true on `.jpg`/`.jpeg` files and ask for their thumbnails.

### Added
- Thumbnails for the Nextcloud clients (`/index.php/core/preview?fileId=`), for JPEG photos: decoded directly at 1/2,
  1/4 or 1/8 of the size, reduced to the size asked (at most 1,280 px), **turned upright** according to the photo's EXIF
  orientation, computed on every request and **never written to disk** (the clients keep their own cache). At most 2
  decodings at once; dimensions checked before decoding (≤ 100 Mpx, progressive ≤ 12 Mpx), ≤ 64 MiB read. No thumbnail
  for PNG, HEIC, screenshots or videos: 404, the client keeps its icon, as before.
- The search index keeps each file's `oc:fileid` (+8 bytes per entry) to find a file from its `fileId`.
- Dependencies: `jpeg-decoder` 0.3.2 (image-rs) and `jpeg-encoder` 0.7.1, both built without any `unsafe` code
  (`forbid(unsafe_code)`) and without dependencies of their own (`docs/dev/DEPS.md`). `jpeg-encoder` carries the IJG
  licence: allowed for this crate only in `deny.toml`, attribution at the bottom of the README.

### Tests
- `client_thumbnails` (end to end: has-preview, size and upright result, cap, 401, 404 cases, other tenant, overwritten
  file); `nc::thumb::tests` (orientation in both byte orders, the 8 rotations, averaging, real photos, truncations,
  oversized dimensions refused before decoding); fuzz target `thumb` (decoder included).

## 0.7.3 — 2026-11-16

### Before upgrading
- Nothing to migrate. A rename from the edit page is an ordinary rename for the sync clients; like any rename, it ends
  the file's share links (they do not follow a rename, §8.6).

### Added
- Rename from the edit page: the name is a field in the header. The contents are saved first, then the file is renamed
  in its folder (identity, tags and star kept; never over an existing item). A name refused (not a text name, "/",
  reserved, invalid) saves nothing; a name taken saves the contents and says it was not renamed. A warning shows when the
  file has a share link. The icon and colouring follow the name being typed (.txt → .md → .json).

### Tests
- `text_edit_rename`; `render::tests::text_extensions_are_text`.

### Fixed
- Name dialog (new folder, new text file, rename): pressing **Enter** after typing the name cancelled silently, since the
  dialog's first button is "Cancel" and Enter triggers a form's first button (since J3b). Enter now confirms a non-empty
  name; only the "Confirm" button worked before.

## 0.7.2 — 2026-11-16

### Before upgrading
- Nothing to migrate, no change visible to sync clients (web interface only).

### Added
- "Recent activity": a **Recently deleted** section, the 4 items most recently moved to the trash (where they were,
  when), with a link to the trash to restore them. Permanently deleted items are gone and are not shown.

### Changed
- "Recently modified" renamed **Recent files** (since 0.7.1 it lists the last activity: added, changed, moved, tagged).

### Tests
- `upload_with_old_date_is_recent_activity` also covers the deleted items (at most 4, gone once the trash is emptied,
  hostile name escaped).

## 0.7.1 — 2026-11-16

### Before upgrading
- Nothing to migrate. The search index takes 8 more bytes per entry (rebuilt by itself on first use).

### Fixed
- Uploaded files missing from "Recent activity": an upload keeps the file's own date (`X-OC-Mtime`, sent by the web
  interface and the clients), so a photo taken in 2023 and uploaded today was not "recent". The box now orders files by
  their **last activity** (the inode's change time: added, changed, moved, tagged or starred) and shows when it happened;
  the modification date shown elsewhere stays the original one, and the clients' "Recent" tab (WebDAV) is unchanged.
  After a `rescan` that gives identities, or a restore from backup, the files concerned count as recent activity.

### Tests
- `upload_with_old_date_is_recent_activity` (fails without the fix).

## 0.7.0 — 2026-11-16

### Before upgrading
- Nothing to migrate. A file saved from the web is an ordinary write: sync clients download the new version.

### Added
- **Text editing** from the web interface: "Edit" on a text file (txt, md, json, sh, yaml, csv…) of 512 KiB at most in
  UTF-8. Plain form (works without JavaScript); Ctrl+S saves; warning before leaving with unsaved changes. Identity, tags,
  favorite and share links kept; line ends (LF or CRLF) kept.
- Conflict: if the file changed elsewhere since it was opened, nothing is saved; the text typed comes back with
  "Replace it with my text" or "Discard my changes and reload".
- Markdown: "Preview" rendered by the server (same sanitizing as the details page), next to the text on wide screens.
- Syntax colouring of JSON, shell and Markdown, when reading (details page, and code blocks of a Markdown file) and
  editing: `static/text.js`, 2.8 KB gzip, loaded only by these pages.
- "+ New" menu in a folder (replaces "New folder"): **Folder** or **Text file**. The text file is created empty by the
  server (a text name: .txt, .md, .json, .sh…; ".txt" added when there is no extension; never over an existing item),
  then opens in the editor.
- "Copy the contents" button in the top right corner of a text file shown in full (txt, md, json, sh, yaml…): copies
  the file itself (Markdown: its source, line ends kept).

### Fixed
- Creating a folder, renaming, moving to the trash or moving by drag and drop from a folder's page did the action, then
  opened `/web/files/[object Response]` ("Not found") instead of refreshing the list (since 0.5.0: the refresh received
  the server's answer as its address).

### Security
- Editing goes through the same WebDAV write path (read-only, space reserve, quota, atomic write); larger form body
  (1.5 MiB) on this route only, **read only after the session is checked** (a visitor cannot make the server hold it in
  memory); colouring linear on any text (a crafted file from a drop link cannot freeze the page).

### Tests
- `text_edit_save_conflict_and_limits`, `text_edit_security`, `text_edit_read_only`, `text_file_create`.

## 0.6.1 — 2026-11-16

### Before upgrading
- Nothing to migrate, no change visible to sync clients (web interface only).

### Changed
- After "Create the link", the "Shared links" page opens on a "Link created" card: the item, the full link ready to copy
  (the Copy button has the focus), its options, and a way back to the item. Its row in the list is marked "New".

### Fixed
- Reloading the page after creating a link created a second one: creation now answers a redirect.

### Tests
- `share_created_is_shown_first`.

## 0.6.0 — 2026-11-16

### Before upgrading
- Nothing to migrate, no change visible to sync clients (their WebDAV search keeps its behaviour, newest first).
- The search bar of a folder's page now searches **in that folder** (and its subfolders); the results page shows
  "In « folder » ✕" and, when nothing is found, "Search everywhere".

### Changed
- Search ignores accents, case and punctuation: `impots` finds "Impôts.pdf", `rapport final` finds
  "rapport_final-v2.docx"; same for tags (`tag:impots`).
- Results ranked over the whole space (the 200 best, no longer the first 200 found): exact name, then words that start a
  word of the name, then elsewhere; within a rank, newest first, then by name.
- Words found highlighted in the names.

### Added
- Filters: `type:` (`folder`, `image`, `video`, `audio`, `pdf`, `doc`, `archive`, `code`), `is:fav`, `after:` and
  `before:` (`2024`, `2024-03`, `2024-03-15`, local time). An unknown or invalid operator is searched as words.
- Filter chips on the search page (types, last 7 / 30 days, this year, starred): plain links, without JavaScript.

### Fixed
- Found by fuzzing before release: some letters (`ǣ`) folded differently on a second pass.

### Tests
- `search_scope_and_filters`, `index::tests::rank_scope_and_filters`, `render::tests::periods_and_highlights`; new fuzz
  target `query` (682,000 runs, no crash). Worst case over 100,000 files: 36 ms (`VALIDATION.md` §7).

## 0.5.5 — 2026-11-15

### Before upgrading
- Nothing to migrate, no change visible to sync clients (web interface only).

### Changed
- Preview panel: ← → go to the previous / next document, ↑ ↓ scroll the document shown (long text and Markdown);
  text scrolls with the panel, which goes back to the top on each new document.

### Fixed
- "…" before the delete button on every row: with a monospace font, the spaces between the buttons made them wider
  than the column. The buttons are now a flex row with a fixed gap (width independent of the font), and the
  actions column never shows an ellipsis. On phones, the column no longer cuts its two buttons.

## 0.5.4 — 2026-11-15

### Before upgrading
- Nothing to migrate, no change visible to sync clients (web interface only).

### Fixed
- Folder rows twice as tall and "…" in the actions column (0.5.3): the empty slot replacing the preview button
  reused the `.vide` class of the empty-folder message and inherited its padding. Renamed; actions column 13rem.

### Tests
- A folder row carries the empty slot, not the empty-state class.

## 0.5.3 — 2026-11-15

### Before upgrading
- Nothing to migrate, no change visible to sync clients (web interface only). The English interface says
  **Starred** where it said Favorites (URLs unchanged).

### Changed
- English interface: **Starred** instead of Favorites (star button: Star; French unchanged: Favoris).
- Starred page: the folder an item comes from is left-aligned under its name, after "From:" ("Depuis :").
- Preview panel: ↑ ↓ ← → show the previous / next previewable item of the list, the row shown is highlighted.
- Row actions always in the same place: an empty slot where there is no preview (folders, other files).
- The details page of a file or folder keeps the sidebar tree, opened on its folder.

### Fixed
- Tables without a checkbox column (Starred page, public link page) no longer center their first column.
- File rows: the delete button was cut off and replaced by "…" (actions column too narrow for five buttons).

## 0.5.2 — 2026-11-15

### Before upgrading
- Nothing to migrate, no change visible to sync clients (web interface only).

### Changed
- **Shared links** page redone: one compact row per link (type icon, name and folder, chips for access, password and
  expiry, usage), actions on the right (Copy link, URL, Revoke), "History" as a quiet link. The URL is no longer shown in
  a field: **URL** opens a bubble with the link selected (native popover, works without JavaScript).
- The history no longer has a link selector (unreadable with many links): a row's History filters it, and a chip
  names the link (with its state once ended) with ✕ to show every link again.

### Fixed
- **Copy link** did nothing on plain HTTP (the clipboard API exists only on HTTPS): it falls back to the older copy
  command, and if that fails too, the bubble opens with the URL selected.

### Tests
- Link row (folder icon, copy button tied to its bubble, no selector); ended, suspended and exhausted links checked
  through the filter chip.

## 0.5.1 — 2026-11-15

### Before upgrading
- Nothing to migrate, no change visible to sync clients (web interface only).

### Changed
- List or grid is remembered (cookie, a year, per browser): moving to another folder from the tree, the breadcrumbs
  or a folder keeps the view chosen last, until **List** is clicked.
- Icon colours: text files slate blue, videos raspberry; only unknown files stay grey.

### Tests
- The grid choice sets the cookie, another folder opens in the grid, `view=list` goes back and is remembered.

## 0.5.0 — 2026-11-15

### Before upgrading
- Nothing to migrate, no change visible to sync clients (web interface only).

### Added
- One-click favorite (star) from a listing; tags and sharing in popovers.
- Logo (the daemon in its box) in the header, the footer, the sign-in page and the favicon.

### Changed
- File-type icons from Tabler Icons (MIT, see `static/icons/NOTICE`), one colour per type, and **the same set in every
  view**: list, grid, recent activity, favorites, search, trash and details. The old hand-drawn set is removed.
- Sorting the file list (Name, Size, Modified, Tags) replaces only the list: no page reload, the recent activity box
  and the scroll position stay put; the address and the browser's Back button still follow the sort.
- Sidebar tree text slightly larger.

### Fixed
- Account → Language: the Save button no longer stretches to the height of the label and the list.

### Tests
- `folder.svg` and `g-folder.svg` serve the same icon.

## 0.4.0 — 2026-11-15

### Before upgrading
- Nothing to migrate, no change visible to clients. The interface is now in English by default (French browsers
  keep French).

### Added
- **Interface language**: English by default, French when the browser asks for it (`Accept-Language`), and a
  **Language** choice in the account page (cookie, a year, per browser). Public links, the Nextcloud login flow
  pages and the messages written by the JavaScript follow the same choice.

### Changed
- Every user-facing string (pages, error pages, notices, dates, sizes, link history, trash, account) is written in
  English in the code and translated by `src/i18n.rs`: the French table is keyed by the English text, an unknown
  string falls back to English.
- Sizes in English notation (`1.5 KiB`) and French one (`1,5 Kio`); CLI and log messages are English.

### Tests
- Language detection (browser, cookie priority), English and French pages end to end, the account switch, and a
  test that every `lang.t("…")` of the templates and the code has a French entry.

## 0.3.0 — 2026-11-15

### Before upgrading
- Nothing to migrate, no change visible to clients.
- If you back up by **file copy** (rclone, `rsync` without `-X`), add `beastbox manifest` right before the copy
  (`docs/admin/backup.md`): without it, a restore loses share links, tags and favorites.
- `rescan` now reads `.beastbox-manifest` if it exists, and stops on an unreadable manifest (without changing anything).
- Documentation reorganized: `docs/admin/` (install, upgrade, back up) and `docs/dev/`.

### Added
- **Identity manifest** (`beastbox manifest --tenant T [--user U]`): makes a backup by **file copy** safe (rclone to a cloud,
  `rsync` without `-X`, `cp`), which loses xattrs. Written into the user's dataset before the copy (`.beastbox-manifest`,
  reserved name, invisible to clients), it travels out and back with it; `rescan` then gives every item without an identity
  its original one, with its tags and favorite, and restores the trash metadata: share links, tags, favorites and trash
  recovered. Rules: a file is matched only at the same path, same size and same time to the second; a folder at the same
  path; an identity already held elsewhere is never reused; an existing xattr always wins. Cost: 1.2 s and 7.3 MB for 100,000
  files.

### Changed
- `rescan` reads the manifest if present, and **fails** if its format is unknown (rather than silently assigning new
  identities). Its output counts the recovered identities.

### Tests
- xattr-less copy of a full tree (accented names, `%`, tags, favorites, trash with a folder), times truncated to the second:
  everything comes back identical. Identity never stolen, existing xattr wins, changed size or time → new identity,
  `rescan --path` scoped. End to end: link, tag and favorite recovered with the manifest, lost without. Format: round trip and
  hostile lines. New fuzzing target (`manifest`). Defects reintroduced to check the tests.

## 0.2.0 — 2026-11-15

### Before upgrading
- **All file ETags change once** (new formula, below): on the first pass after the upgrade, each Nextcloud client rechecks and
  re-downloads the files it syncs. No loss or conflict, but it is the volume of a full sync per device. Preferably do it when
  devices are on a good network.
- Nothing to migrate: no change to the database, configuration or disk.

### Changed
- **File ETags stable across a restore.** They are now computed from the file's persistent identity, its time (to the
  nanosecond), its size and the SHA-1 recorded at write time, no longer from its inode. A restore (restic, a copy that keeps
  xattrs) or a migration to another server therefore no longer re-downloads everything: only files that really differ from
  the backup are. Measured on the bench before this change: 3.3 GB re-downloaded by two desktop clients after a full restore.
  A file without an identity (arrived outside the application, before `rescan`) keeps the old formula.

### Tests
- Restore simulated on real files (new inode, same xattrs and time): same ETag. Two writes of the same size and the same
  `X-OC-Mtime`, different contents: different ETag, end to end over WebDAV. One invariant per field of the formula, and
  independently computed reference values, so that no formula change goes unnoticed. Each test checked by reintroducing the
  defect (SHA-1 removed, inode put back).

## 0.1.0 — 2026-11-15

First tagged release: the state of the test bench at the end of milestone J4 (code done, demonstrations remaining). Never
publicly exposed: the human security review from J3 is still to be done before any exposure.

### Added
- **Nextcloud-client-compatible server** (desktop, Android, `rclone`): WebDAV (PROPFIND, GET with ranges, PUT, MKCOL, MOVE,
  COPY, DELETE to the trash, PROPPATCH `oc:favorite`), chunked upload v2, Login Flow v2, OCS (capabilities, user), WebDAV
  `SEARCH` (the app's Favorites, Recent, Photos tabs), `trashbin`.
- **Multi-tenant**: one tenant per host name, one ZFS dataset per user (quota), isolation verified by tests.
- **Data**: atomic write (§0.2), persistent file identity in xattrs, folder ETags propagated and logged, `verify` and
  `rescan`, trash with retention (`trash_days`).
- **Web interface**: files (list, grid, multi-select, preview, tree, move), search (name, tags), Favorites, trash, Account
  page (connected devices named after the client, last use), themes (Green, Nord, Catppuccin, Gruvbox, Graphite, White) and
  light, dark or system mode, local times, footer with the version.
- **Share links**: read or drop, password, expiry, download limit (counted once per download, even with ranges), history
  (downloads, drops, refused passwords; no IP), "Recent activity" box; a link is suspended while its target is in the trash,
  resumed on restore, ended when it is renamed or deleted.
- **Backup and restore** documented and tested (`RESTORE.md`): ZFS snapshot, restic (including to pCloud), total loss of the
  instance recovered from `bastille export` and restic.

### Security
- Authentication failures limited per IP and per tenant; a valid app password is never blocked by another source's failures.
  Login Flow limited to 4 pending flows per IP. XML parsers (PROPFIND, SEARCH, PROPPATCH) fuzzed, a single validation rule for
  names echoed in responses. Attack surface described in `SURFACE.md`.

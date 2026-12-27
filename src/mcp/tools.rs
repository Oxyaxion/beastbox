//! MCP tool schemas and execution. All paths stay inside the authenticated user's root.

use crate::auth::UserCtx;
use crate::fs::{Meta, SafePath};
use crate::http::{App, Base};
use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::response::Response;
use base64ct::Encoding as _;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::io::{Read, Seek, SeekFrom};
use std::sync::Arc;

pub(crate) const MAX_GET_CONTENT: usize = 512 * 1024;
pub(crate) const MAX_PUT_CONTENT: usize = 4 * 1024 * 1024;
const DEFAULT_GET: usize = 64 * 1024;
const MAX_LIST: usize = 500;
const MAX_TRASH_LIST: usize = 200;
const MAX_PAGE: usize = 10_000;

pub(crate) struct Context {
    pub app: Arc<App>,
    pub user: UserCtx,
    pub origin: Base,
}

#[derive(Debug)]
pub(crate) enum CallError {
    Invalid(String),
    Execution(Value),
}

fn invalid<T>(message: impl Into<String>) -> Result<T, CallError> {
    Err(CallError::Invalid(message.into()))
}

fn status_error(status: StatusCode) -> CallError {
    CallError::Execution(json!({
        "error": {
            "status": status.as_u16(),
            "message": status.canonical_reason().unwrap_or("request failed"),
        }
    }))
}

fn io_error(error: &std::io::Error) -> CallError {
    status_error(crate::dav::io_status(error))
}

fn parse<T: DeserializeOwned>(value: Value) -> Result<T, CallError> {
    serde_json::from_value(value).map_err(|e| {
        CallError::Invalid(format!(
            "invalid arguments: {}",
            e.to_string().chars().take(300).collect::<String>()
        ))
    })
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ContentEncoding {
    Text,
    Base64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct SearchInput {
    query: String,
    path: Option<String>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ListInput {
    path: Option<String>,
    page: Option<usize>,
    limit: Option<usize>,
    include_hidden: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StatInput {
    path: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct GetInput {
    path: String,
    offset: Option<u64>,
    length: Option<usize>,
    encoding: Option<ContentEncoding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct PutInput {
    path: String,
    content: String,
    encoding: Option<ContentEncoding>,
    expected_etag: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct UploadStartInput {
    total_size: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct UploadChunkInput {
    upload_id: String,
    part: u32,
    content: String,
    encoding: Option<ContentEncoding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct UploadFinishInput {
    upload_id: String,
    path: String,
    expected_etag: Option<String>,
    total_size: Option<u64>,
    sha1: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct UploadAbortInput {
    upload_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PathInput {
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct MoveInput {
    from: String,
    to: String,
    overwrite: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DeleteInput {
    path: String,
    expected_etag: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetTagsInput {
    path: String,
    tags: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetFavoriteInput {
    path: String,
    favorite: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrashListInput {
    page: Option<usize>,
    limit: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrashRestoreInput {
    slot: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct GrepInput {
    query: String,
    path: Option<String>,
    glob: Option<String>,
    case_sensitive: Option<bool>,
    max_matches: Option<usize>,
    max_matches_per_file: Option<usize>,
}

fn path(raw: &str, root: bool) -> Result<Option<SafePath>, CallError> {
    let trimmed = raw.trim_matches('/');
    if trimmed.is_empty() {
        return if root {
            Ok(None)
        } else {
            invalid("the user root cannot be used for this operation")
        };
    }
    SafePath::new(trimmed)
        .map(Some)
        .map_err(|_| CallError::Invalid("invalid path".into()))
}

fn required_path(raw: &str) -> Result<SafePath, CallError> {
    path(raw, false)?.ok_or_else(|| CallError::Invalid("a file path is required".into()))
}

fn etag(raw: &str) -> Result<String, CallError> {
    if raw.len() == 32 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(format!("\"{}\"", raw.to_ascii_lowercase()))
    } else {
        invalid("expectedEtag must be the 32 hexadecimal characters returned by Beastbox")
    }
}

fn upload_id(raw: &str) -> Result<&str, CallError> {
    let ok = raw
        .strip_prefix("mcp-")
        .is_some_and(|hex| hex.len() == 32 && hex.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
    if ok {
        Ok(raw)
    } else {
        invalid("uploadId must be an upload identifier returned by files_upload_start")
    }
}

fn trash_slot(raw: &str) -> Result<&str, CallError> {
    if raw.len() == 32 && raw.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        Ok(raw)
    } else {
        invalid("slot must be a 32-character lowercase hexadecimal identifier from trash_list")
    }
}

fn sha1_checksum(raw: &str) -> Result<String, CallError> {
    if raw.len() == 40 && raw.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(format!("SHA1:{raw}"))
    } else {
        invalid("sha1 must be 40 hexadecimal characters")
    }
}

fn precondition(expected_etag: Option<&str>) -> Result<(&'static str, String), CallError> {
    match expected_etag {
        Some(value) => Ok(("if-match", etag(value)?)),
        None => Ok(("if-none-match", "*".into())),
    }
}

fn decode_content(content: String, encoding: Option<ContentEncoding>) -> Result<Vec<u8>, CallError> {
    let bytes = match encoding.unwrap_or(ContentEncoding::Text) {
        ContentEncoding::Text => content.into_bytes(),
        ContentEncoding::Base64 => {
            let decoded = base64ct::Base64::decode_vec(&content)
                .map_err(|_| CallError::Invalid("invalid base64 content".into()))?;
            drop(content);
            decoded
        }
    };
    if bytes.len() > MAX_PUT_CONTENT {
        return invalid("decoded content exceeds 4 MiB");
    }
    Ok(bytes)
}

fn bounded(value: Option<usize>, default: usize, max: usize, name: &str) -> Result<usize, CallError> {
    let n = value.unwrap_or(default);
    if n == 0 || n > max {
        invalid(format!("{name} must be between 1 and {max}"))
    } else {
        Ok(n)
    }
}

async fn run_blocking<T: Send + 'static>(
    f: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> Result<T, CallError> {
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(e)) => Err(io_error(&e)),
        Err(_) => Err(status_error(StatusCode::INTERNAL_SERVER_ERROR)),
    }
}

fn meta_json(path: &str, meta: &Meta, tags: Vec<String>, favorite: bool) -> Value {
    json!({
        "path": path,
        "name": path.rsplit('/').next().unwrap_or(path),
        "isDir": meta.is_dir,
        "isFile": meta.is_file,
        "size": meta.size,
        "mtime": meta.mtime,
        "ctime": meta.ctime,
        "etag": crate::etag::of(meta),
        "fileId": crate::etag::fileid(meta),
        "tags": tags,
        "favorite": favorite,
    })
}

fn child(dir: &Option<SafePath>, name: &str) -> Option<SafePath> {
    SafePath::new(&match dir {
        Some(d) => format!("{}/{name}", d.as_str()),
        None => name.to_owned(),
    })
    .ok()
}

async fn search(ctx: &Context, input: SearchInput) -> Result<Value, CallError> {
    if input.query.is_empty() || input.query.chars().count() > 200 {
        return invalid("query must contain between 1 and 200 characters");
    }
    let limit = bounded(input.limit, 50, crate::index::LIMIT, "limit")?;
    let mut query = crate::index::Query::parse(&input.query);
    if query.is_empty() {
        return invalid("query has no searchable term or filter");
    }
    let scope_label = match input.path.as_deref() {
        Some(p) => {
            let parsed = path(p, true)?;
            if !ctx.user.allows_read(parsed.as_ref()) {
                return Err(status_error(StatusCode::FORBIDDEN));
            }
            let label = parsed.as_ref().map_or("", SafePath::as_str).to_owned();
            query.under = parsed;
            label
        }
        None => match ctx.user.scopes() {
            [] => String::new(),
            [one] => {
                query.under = Some(one.clone());
                one.as_str().to_owned()
            }
            many => {
                query.under_any = many.to_vec();
                many.iter().map(SafePath::as_str).collect::<Vec<_>>().join(", ")
            }
        },
    };
    let explicit_path = input.path.is_some();
    let user = ctx.user.clone();
    let user_warm = user.clone();
    user.tenant()
        .index()
        .warm(user.user(), move || user_warm.root())
        .await
        .map_err(|e| io_error(&e))?;
    run_blocking(move || {
        let root = user.root()?;
        if explicit_path
            && let Some(scope) = query.under.as_ref()
            && !root.meta(Some(scope))?.is_dir
        {
            return Err(std::io::Error::from_raw_os_error(libc::ENOTDIR));
        }
        let found = user.tenant().index().search(user.user(), &root, &query)?;
        let more = found.more || found.hits.len() > limit;
        let hits: Vec<Value> = found
            .hits
            .iter()
            .take(limit)
            .filter_map(|hit| {
                let p = SafePath::new(&hit.path).ok()?;
                let meta = root.meta(Some(&p)).ok()?;
                Some(meta_json(&hit.path, &meta, hit.tags.clone(), hit.favorite))
            })
            .collect();
        Ok(json!({
            "hits": hits,
            "more": more,
            "incomplete": found.incomplete,
            "scope": scope_label,
        }))
    })
    .await
}

async fn list(ctx: &Context, input: ListInput) -> Result<Value, CallError> {
    let limit = bounded(input.limit, 100, MAX_LIST, "limit")?;
    let page = input.page.unwrap_or(0);
    if page > MAX_PAGE {
        return invalid(format!("page must be at most {MAX_PAGE}"));
    }
    let dir = match input.path.as_deref() {
        Some(p) => path(p, true)?,
        None => None,
    };
    if !ctx.user.allows_read(dir.as_ref()) {
        return Err(status_error(StatusCode::FORBIDDEN));
    }
    let hidden = input.include_hidden.unwrap_or(false);
    let user = ctx.user.clone();
    run_blocking(move || {
        let root = user.root()?;
        let listed = crate::web::list(&root, dir.as_ref(), "name", false, (page, limit), (true, hidden), None)?;
        let total = listed.total;
        let current_page = listed.page;
        let pages = listed.pages;
        let truncated = listed.truncated;
        let mut skipped = 0usize;
        let mut entries = Vec::new();
        for entry in listed.entries {
            if let Some(full) = child(&dir, &entry.name) {
                entries.push(meta_json(full.as_str(), &entry.meta, entry.tags, entry.favorite));
            } else {
                skipped += 1;
            }
        }
        Ok(json!({
            "entries": entries,
            "page": current_page,
            "limit": limit,
            "total": total,
            "pages": pages,
            "truncated": truncated,
            "hasMore": current_page.saturating_add(1) < pages,
            "skipped": skipped,
        }))
    })
    .await
}

async fn stat(ctx: &Context, input: StatInput) -> Result<Value, CallError> {
    let dir = match input.path.as_deref() {
        Some(p) => path(p, true)?,
        None => None,
    };
    if !ctx.user.allows_read(dir.as_ref()) {
        return Err(status_error(StatusCode::FORBIDDEN));
    }
    let user = ctx.user.clone();
    run_blocking(move || {
        let root = user.root()?;
        let meta = root.meta(dir.as_ref())?;
        let (tags, favorite) = root.labels(dir.as_ref())?;
        Ok(meta_json(
            dir.as_ref().map(SafePath::as_str).unwrap_or(""),
            &meta,
            tags,
            favorite,
        ))
    })
    .await
}

async fn get(ctx: &Context, input: GetInput) -> Result<Value, CallError> {
    let path = required_path(&input.path)?;
    if !ctx.user.allows_read(Some(&path)) {
        return Err(status_error(StatusCode::FORBIDDEN));
    }
    let length = bounded(input.length, DEFAULT_GET, MAX_GET_CONTENT, "length")?;
    let offset = input.offset.unwrap_or(0);
    let encoding = input.encoding.unwrap_or(ContentEncoding::Text);
    let user = ctx.user.clone();
    let p = path.clone();
    let opened = run_blocking(move || {
        let root = user.root()?;
        let (mut file, meta) = root.open_file(&p)?;
        if offset > meta.size {
            return Ok(None);
        }
        file.seek(SeekFrom::Start(offset))?;
        let mut bytes = Vec::new();
        file.take(length as u64).read_to_end(&mut bytes)?;
        Ok(Some((meta, bytes)))
    })
    .await?;
    let Some((meta, bytes)) = opened else {
        return Err(status_error(StatusCode::RANGE_NOT_SATISFIABLE));
    };
    let content = match encoding {
        ContentEncoding::Text => std::str::from_utf8(&bytes).map(str::to_owned).map_err(|_| {
            CallError::Execution(json!({
                "error": {"status": 415, "message": "the requested byte range is not valid UTF-8; use base64 or align the range"}
            }))
        })?,
        ContentEncoding::Base64 => base64ct::Base64::encode_string(&bytes),
    };
    let read = bytes.len() as u64;
    Ok(json!({
        "path": path.as_str(),
        "encoding": match encoding { ContentEncoding::Text => "text", ContentEncoding::Base64 => "base64" },
        "content": content,
        "offset": offset,
        "length": read,
        "size": meta.size,
        "truncated": offset.saturating_add(read) < meta.size,
        "etag": crate::etag::of(&meta),
        "fileId": crate::etag::fileid(&meta),
    }))
}

fn build_request(method: Method, headers: Vec<(&str, String)>, body: Vec<u8>) -> Result<Request<Body>, CallError> {
    let mut builder = Request::builder().method(method).uri("/");
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    builder
        .body(Body::from(body))
        .map_err(|_| CallError::Invalid("could not build the internal request".into()))
}

async fn dav_call(
    ctx: &Context,
    method: Method,
    raw_path: &str,
    headers: Vec<(&str, String)>,
    body: Vec<u8>,
) -> Result<Response, CallError> {
    let request = build_request(method, headers, body)?;
    Ok(crate::dav::web_dav(ctx.app.clone(), ctx.user.clone(), ctx.origin.clone(), raw_path, request).await)
}

async fn upload_call(
    ctx: &Context,
    method: Method,
    raw_path: &str,
    headers: Vec<(&str, String)>,
    body: Vec<u8>,
) -> Result<Response, CallError> {
    let request = build_request(method, headers, body)?;
    Ok(crate::dav::web_upload(ctx.app.clone(), ctx.user.clone(), ctx.origin.clone(), raw_path, request).await)
}

fn written_result(path: &SafePath, response: &Response) -> Result<Value, CallError> {
    let status = response.status();
    if status != StatusCode::CREATED && status != StatusCode::NO_CONTENT {
        return Err(status_error(status));
    }
    let header = |name: &str| {
        response
            .headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    };
    let raw_etag = header("etag");
    let raw_fileid = header("oc-fileid");
    let fileid = raw_fileid
        .strip_suffix("ocbeastbox")
        .and_then(|dec| dec.parse::<u64>().ok());
    let size = response.extensions().get::<u64>().copied();
    Ok(json!({
        "path": path.as_str(),
        "created": status == StatusCode::CREATED,
        "size": size,
        "etag": raw_etag.trim_matches('"'),
        "fileId": fileid,
    }))
}

async fn put(ctx: &Context, input: PutInput) -> Result<Value, CallError> {
    let path = required_path(&input.path)?;
    if !ctx.user.allows_write(Some(&path)) {
        return Err(status_error(StatusCode::FORBIDDEN));
    }
    let bytes = decode_content(input.content, input.encoding)?;
    let pre = precondition(input.expected_etag.as_deref())?;
    let size = bytes.len();
    let response = dav_call(
        ctx,
        Method::PUT,
        path.as_str(),
        vec![
            pre,
            ("content-length", size.to_string()),
            ("content-type", "application/octet-stream".into()),
        ],
        bytes,
    )
    .await?;
    written_result(&path, &response)
}

async fn upload_start(ctx: &Context, input: UploadStartInput) -> Result<Value, CallError> {
    let token = crate::auth::random_hex::<16>().map_err(|_| status_error(StatusCode::INTERNAL_SERVER_ERROR))?;
    let id = format!("mcp-{token}");
    let method = Method::from_bytes(b"MKCOL").map_err(|_| CallError::Invalid("invalid internal method".into()))?;
    let mut headers = Vec::new();
    if let Some(total) = input.total_size {
        headers.push(("oc-total-length", total.to_string()));
    }
    let response = upload_call(ctx, method, &id, headers, Vec::new()).await?;
    if response.status() != StatusCode::CREATED {
        return Err(status_error(response.status()));
    }
    Ok(json!({
        "uploadId": id,
        "maxChunkBytes": MAX_PUT_CONTENT,
        "maxParts": crate::fs::MAX_CHUNKS,
    }))
}

async fn upload_chunk(ctx: &Context, input: UploadChunkInput) -> Result<Value, CallError> {
    let id = upload_id(&input.upload_id)?;
    if !(1..=crate::fs::MAX_CHUNKS).contains(&input.part) {
        return invalid(format!("part must be between 1 and {}", crate::fs::MAX_CHUNKS));
    }
    let bytes = decode_content(input.content, input.encoding)?;
    let size = bytes.len();
    let response = upload_call(
        ctx,
        Method::PUT,
        &format!("{id}/{}", input.part),
        vec![
            ("content-length", size.to_string()),
            ("content-type", "application/octet-stream".into()),
        ],
        bytes,
    )
    .await?;
    if response.status() != StatusCode::CREATED {
        return Err(status_error(response.status()));
    }
    Ok(json!({
        "uploadId": id,
        "part": input.part,
        "size": size,
    }))
}

async fn upload_finish(ctx: &Context, input: UploadFinishInput) -> Result<Value, CallError> {
    let id = upload_id(&input.upload_id)?;
    let path = required_path(&input.path)?;
    if !ctx.user.allows_write(Some(&path)) {
        return Err(status_error(StatusCode::FORBIDDEN));
    }
    let pre = precondition(input.expected_etag.as_deref())?;
    let mut headers = vec![
        ("destination", crate::dav::href("/web/dav/", Some(path.as_str()), false)),
        pre,
        ("content-length", "0".into()),
    ];
    if let Some(total) = input.total_size {
        headers.push(("oc-total-length", total.to_string()));
    }
    if let Some(sha1) = input.sha1.as_deref() {
        headers.push(("oc-checksum", sha1_checksum(sha1)?));
    }
    let method = Method::from_bytes(b"MOVE").map_err(|_| CallError::Invalid("invalid internal method".into()))?;
    let response = upload_call(ctx, method, &format!("{id}/.file"), headers, Vec::new()).await?;
    written_result(&path, &response)
}

async fn upload_abort(ctx: &Context, input: UploadAbortInput) -> Result<Value, CallError> {
    let id = upload_id(&input.upload_id)?;
    let response = upload_call(
        ctx,
        Method::DELETE,
        id,
        vec![("content-length", "0".into())],
        Vec::new(),
    )
    .await?;
    if response.status() != StatusCode::NO_CONTENT {
        return Err(status_error(response.status()));
    }
    Ok(json!({
        "uploadId": id,
        "aborted": true,
    }))
}

async fn mkdir(ctx: &Context, input: PathInput) -> Result<Value, CallError> {
    let path = required_path(&input.path)?;
    if !ctx.user.allows_mkdir(&path) {
        return Err(status_error(StatusCode::FORBIDDEN));
    }
    let method = Method::from_bytes(b"MKCOL").map_err(|_| CallError::Invalid("invalid internal method".into()))?;
    let response = dav_call(ctx, method, path.as_str(), Vec::new(), Vec::new()).await?;
    if response.status() != StatusCode::CREATED {
        return Err(status_error(response.status()));
    }
    Ok(json!({"path": path.as_str(), "created": true, "isDir": true}))
}

async fn move_copy(ctx: &Context, input: MoveInput, copy: bool) -> Result<Value, CallError> {
    let from = required_path(&input.from)?;
    let to = required_path(&input.to)?;
    if from == to {
        return invalid("source and destination are identical");
    }
    let from_ok = if copy {
        ctx.user.allows_read(Some(&from))
    } else {
        ctx.user.allows_write(Some(&from))
    };
    if !from_ok || !ctx.user.allows_write(Some(&to)) {
        return Err(status_error(StatusCode::FORBIDDEN));
    }
    let destination = crate::dav::href("/web/dav/", Some(to.as_str()), false);
    let overwrite = if input.overwrite.unwrap_or(false) { "T" } else { "F" };
    let method = if copy {
        Method::from_bytes(b"COPY")
    } else {
        Method::from_bytes(b"MOVE")
    }
    .map_err(|_| CallError::Invalid("invalid internal method".into()))?;
    let response = dav_call(
        ctx,
        method,
        from.as_str(),
        vec![
            ("destination", destination),
            ("overwrite", overwrite.into()),
            ("content-length", "0".into()),
        ],
        Vec::new(),
    )
    .await?;
    let status = response.status();
    if status != StatusCode::CREATED && status != StatusCode::NO_CONTENT {
        return Err(status_error(status));
    }
    Ok(json!({
        "from": from.as_str(),
        "to": to.as_str(),
        "copied": copy,
        "replaced": status == StatusCode::NO_CONTENT,
    }))
}

async fn delete(ctx: &Context, input: DeleteInput) -> Result<Value, CallError> {
    let path = required_path(&input.path)?;
    if !ctx.user.allows_write(Some(&path)) {
        return Err(status_error(StatusCode::FORBIDDEN));
    }
    let expected = etag(&input.expected_etag)?;
    let response = dav_call(
        ctx,
        Method::DELETE,
        path.as_str(),
        vec![("if-match", expected), ("content-length", "0".into())],
        Vec::new(),
    )
    .await?;
    if response.status() != StatusCode::NO_CONTENT {
        return Err(status_error(response.status()));
    }
    Ok(json!({"path": path.as_str(), "deleted": true, "trashed": true}))
}

async fn set_tags(ctx: &Context, input: SetTagsInput) -> Result<Value, CallError> {
    let path = required_path(&input.path)?;
    if !ctx.user.allows_write(Some(&path)) {
        return Err(status_error(StatusCode::FORBIDDEN));
    }
    if input.tags.len() > crate::fs::MAX_TAGS {
        return invalid(format!("at most {} tags per item", crate::fs::MAX_TAGS));
    }
    let mut normalized = Vec::with_capacity(input.tags.len().min(crate::fs::MAX_TAGS));
    for raw in &input.tags {
        let Some(tag) = crate::fs::normalize_tag(raw) else {
            return invalid(format!(
                "each tag must be 1 to {} letters, digits, spaces, - or _",
                crate::fs::MAX_TAG_LEN
            ));
        };
        if !normalized.contains(&tag) {
            if normalized.len() >= crate::fs::MAX_TAGS {
                return invalid(format!("at most {} tags per item", crate::fs::MAX_TAGS));
            }
            normalized.push(tag);
        }
    }
    if let Err(r) = crate::dav::write::writable_tenant(&ctx.app, ctx.user.tenant()).await {
        return Err(status_error(r.status()));
    }
    let user = ctx.user.clone();
    let p = path.clone();
    let tags_out = normalized.clone();
    let meta = run_blocking(move || {
        let _write = user.tenant().write_lock(user.user())?;
        let root = user.root()?;
        let meta = root.meta(Some(&p))?;
        root.set_tags(Some(&p), &normalized)?;
        user.tenant()
            .index()
            .refresh(user.user(), &root, &[p.split_parent().0.as_ref()]);
        Ok(meta)
    })
    .await?;
    Ok(json!({
        "path": path.as_str(),
        "tags": tags_out,
        "etag": crate::etag::of(&meta),
    }))
}

async fn set_favorite(ctx: &Context, input: SetFavoriteInput) -> Result<Value, CallError> {
    let path = required_path(&input.path)?;
    if !ctx.user.allows_write(Some(&path)) {
        return Err(status_error(StatusCode::FORBIDDEN));
    }
    if let Err(r) = crate::dav::write::writable_tenant(&ctx.app, ctx.user.tenant()).await {
        return Err(status_error(r.status()));
    }
    let user = ctx.user.clone();
    let p = path.clone();
    let fav = input.favorite;
    let meta = run_blocking(move || {
        let _write = user.tenant().write_lock(user.user())?;
        let root = user.root()?;
        let meta = root.meta(Some(&p))?;
        root.set_favorite(Some(&p), fav)?;
        user.tenant()
            .index()
            .refresh(user.user(), &root, &[p.split_parent().0.as_ref()]);
        Ok(meta)
    })
    .await?;
    Ok(json!({
        "path": path.as_str(),
        "favorite": fav,
        "etag": crate::etag::of(&meta),
    }))
}

async fn trash_list(ctx: &Context, input: TrashListInput) -> Result<Value, CallError> {
    if ctx.user.is_scoped() {
        return Err(status_error(StatusCode::FORBIDDEN));
    }
    let limit = bounded(input.limit, 50, MAX_TRASH_LIST, "limit")?;
    let page = input.page.unwrap_or(0);
    if page > MAX_PAGE {
        return invalid(format!("page must be at most {MAX_PAGE}"));
    }
    let user = ctx.user.clone();
    let items = run_blocking(move || user.root()?.trash_list()).await?;
    let total = items.len();
    let truncated = total >= crate::fs::TRASH_LIST_MAX;
    let pages = total.div_ceil(limit).max(1);
    let current_page = page.min(pages.saturating_sub(1));
    let start = current_page.saturating_mul(limit);
    let entries: Vec<Value> = items
        .into_iter()
        .skip(start)
        .take(limit)
        .map(|item| {
            json!({
                "slot": item.slot,
                "name": item.name,
                "origin": item.origin.as_ref().map(SafePath::as_str),
                "deleted": item.deleted,
                "by": item.by,
                "isDir": item.is_dir,
                "size": item.size,
            })
        })
        .collect();
    Ok(json!({
        "entries": entries,
        "page": current_page,
        "limit": limit,
        "total": total,
        "pages": pages,
        "hasMore": current_page.saturating_add(1) < pages,
        "truncated": truncated,
    }))
}

async fn trash_restore(ctx: &Context, input: TrashRestoreInput) -> Result<Value, CallError> {
    if ctx.user.is_scoped() {
        return Err(status_error(StatusCode::FORBIDDEN));
    }
    let slot = trash_slot(&input.slot)?.to_owned();
    if let Err(r) = crate::dav::write::writable_tenant(&ctx.app, ctx.user.tenant()).await {
        return Err(status_error(r.status()));
    }
    let user = ctx.user.clone();
    let slot_for_io = slot.clone();
    let restored = run_blocking(move || crate::dav::write::restore(&user, &slot_for_io)).await?;
    Ok(json!({
        "slot": slot,
        "restoredPath": restored.as_str(),
    }))
}

async fn grep(ctx: &Context, input: GrepInput) -> Result<Value, CallError> {
    if input.query.is_empty() || input.query.chars().count() > 200 {
        return invalid("query must contain between 1 and 200 characters");
    }
    let max_matches = bounded(
        input.max_matches,
        super::grep::DEFAULT_MATCHES,
        super::grep::MAX_MATCHES,
        "maxMatches",
    )?;
    let max_per_file = bounded(
        input.max_matches_per_file,
        super::grep::DEFAULT_MATCHES_PER_FILE,
        super::grep::MAX_MATCHES_PER_FILE,
        "maxMatchesPerFile",
    )?;
    let glob = match input.glob.as_deref() {
        Some(raw) => Some(
            crate::index::parse_glob(raw)
                .ok_or_else(|| CallError::Invalid("glob must be a filename pattern without / (max 64 chars)".into()))?,
        ),
        None => None,
    };
    let (target, scope_label) = match input.path.as_deref() {
        Some(p) => {
            let parsed = path(p, true)?;
            if !ctx.user.allows_read(parsed.as_ref()) {
                return Err(status_error(StatusCode::FORBIDDEN));
            }
            let label = parsed.as_ref().map_or("", SafePath::as_str).to_owned();
            (Some(parsed), label)
        }
        None => {
            let label = match ctx.user.scopes() {
                [] => String::new(),
                [one] => one.as_str().to_owned(),
                many => many.iter().map(SafePath::as_str).collect::<Vec<_>>().join(", "),
            };
            (None, label)
        }
    };
    let _permit = match tokio::time::timeout(super::grep::GREP_WAIT, ctx.app.mcp_grep.clone().acquire_owned()).await {
        Ok(Ok(p)) => p,
        _ => return Err(status_error(StatusCode::SERVICE_UNAVAILABLE)),
    };
    let user = ctx.user.clone();
    // If an explicit non-root path points directly to a file, scan it without warming the index.
    let single_file = match &target {
        Some(Some(p)) => {
            let u = user.clone();
            let p_check = p.clone();
            run_blocking(move || Ok(u.root()?.meta(Some(&p_check))?.is_file)).await?
        }
        _ => false,
    };
    if !single_file {
        let u_warm = user.clone();
        user.tenant()
            .index()
            .warm(user.user(), move || u_warm.root())
            .await
            .map_err(|e| io_error(&e))?;
    }
    let case_sensitive = input.case_sensitive.unwrap_or(false);
    let query_str = input.query;
    run_blocking(move || {
        let root = user.root()?;
        let opts = super::grep::Options::new(query_str, case_sensitive, max_matches, max_per_file);
        if single_file && let Some(Some(p)) = target {
            let name = p.split_parent().1;
            if glob.as_deref().is_some_and(|g| !crate::index::matches_glob(g, name)) {
                return Ok(json!({
                    "matches": [],
                    "scannedFiles": 0,
                    "skippedLarge": 0,
                    "skippedBinary": 0,
                    "truncated": false,
                    "scope": scope_label,
                }));
            }
            if !super::grep::is_candidate(name) {
                return Ok(json!({
                    "matches": [],
                    "scannedFiles": 0,
                    "skippedLarge": 0,
                    "skippedBinary": 1,
                    "truncated": false,
                    "scope": scope_label,
                }));
            }
            let out = super::grep::scan_paths(&root, &[p], &opts, false);
            return Ok(json!({
                "matches": out.matches,
                "scannedFiles": out.scanned_files,
                "skippedLarge": out.skipped_large,
                "skippedBinary": out.skipped_binary,
                "truncated": out.truncated,
                "scope": scope_label,
            }));
        }
        let mut q = crate::index::Query {
            files_named: Some(super::grep::is_candidate),
            max_hits: Some(super::grep::MAX_FILES),
            max_size: Some(super::grep::MAX_FILE_BYTES),
            ..Default::default()
        };
        if let Some(g) = glob {
            q.globs.push(g);
        }
        match target {
            Some(under) => q.under = under,
            None => match user.scopes() {
                [] => {}
                [one] => q.under = Some(one.clone()),
                many => q.under_any = many.to_vec(),
            },
        }
        let found = user.tenant().index().search(user.user(), &root, &q)?;
        let candidates: Vec<SafePath> = found.hits.iter().filter_map(|h| SafePath::new(&h.path).ok()).collect();
        let out = super::grep::scan_paths(
            &root,
            &candidates,
            &opts,
            found.more || found.incomplete || found.skipped_size > 0,
        );
        Ok(json!({
            "matches": out.matches,
            "scannedFiles": out.scanned_files,
            "skippedLarge": out.skipped_large.saturating_add(found.skipped_size),
            "skippedBinary": out.skipped_binary,
            "truncated": out.truncated,
            "scope": scope_label,
        }))
    })
    .await
}

pub(crate) async fn call(ctx: &Context, name: &str, arguments: Value) -> Result<Value, CallError> {
    let is_write = matches!(
        name,
        "files_put"
            | "files_upload_start"
            | "files_upload_chunk"
            | "files_upload_finish"
            | "files_upload_abort"
            | "files_mkdir"
            | "files_move"
            | "files_copy"
            | "files_delete"
            | "files_set_tags"
            | "files_set_favorite"
            | "trash_restore"
    );
    if is_write && ctx.user.is_read_only() {
        return Err(status_error(StatusCode::FORBIDDEN));
    }
    match name {
        "files_search" => search(ctx, parse(arguments)?).await,
        "files_list" => list(ctx, parse(arguments)?).await,
        "files_stat" => stat(ctx, parse(arguments)?).await,
        "files_get" => get(ctx, parse(arguments)?).await,
        "files_grep" => grep(ctx, parse(arguments)?).await,
        "trash_list" => trash_list(ctx, parse(arguments)?).await,
        "files_put" => put(ctx, parse(arguments)?).await,
        "files_upload_start" => upload_start(ctx, parse(arguments)?).await,
        "files_upload_chunk" => upload_chunk(ctx, parse(arguments)?).await,
        "files_upload_finish" => upload_finish(ctx, parse(arguments)?).await,
        "files_upload_abort" => upload_abort(ctx, parse(arguments)?).await,
        "files_mkdir" => mkdir(ctx, parse(arguments)?).await,
        "files_move" => move_copy(ctx, parse(arguments)?, false).await,
        "files_copy" => move_copy(ctx, parse(arguments)?, true).await,
        "files_delete" => delete(ctx, parse(arguments)?).await,
        "files_set_tags" => set_tags(ctx, parse(arguments)?).await,
        "files_set_favorite" => set_favorite(ctx, parse(arguments)?).await,
        "trash_restore" => trash_restore(ctx, parse(arguments)?).await,
        _ => invalid("unknown tool"),
    }
}

fn schema(properties: Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    })
}

fn annotations(read_only: bool, destructive: bool) -> Value {
    json!({
        "readOnlyHint": read_only,
        "destructiveHint": destructive,
        "idempotentHint": read_only,
        "openWorldHint": false,
    })
}

fn tool(name: &str, description: &str, input: Value, read_only: bool, destructive: bool) -> Value {
    json!({
        "name": name,
        "description": description,
        "inputSchema": input,
        "annotations": annotations(read_only, destructive),
    })
}

/// Tool discovery is built per call: no mutable or global protocol state.
pub(crate) fn tool_list(read_only: bool, scoped: bool) -> Vec<Value> {
    let path = json!({"type": "string", "description": "Relative path; leading and trailing slashes are ignored"});
    let optional_path = json!({"type": "string", "description": "Relative directory; omit for the user root"});
    let mut tools = vec![
        tool(
            "files_search",
            "Search entry names, parent folder names and metadata (not file contents). Optional path restricts results to that directory and its subdirectories. Results are ranked by relevance (name matches first, then path matches; up to 200; refine query or path when more is true).",
            schema(
                json!({
                    "query": {
                        "type": "string",
                        "maxLength": 200,
                        "description": "Space-separated words (AND, case/accent-insensitive; at least one must match the entry name, others may match parent folders), globs (* and ?), and filters: is:fav, tag:<name>, type:folder|image|video|audio|pdf|doc|archive|code, after:YYYY[-MM[-DD]], before:YYYY[-MM[-DD]]"
                    },
                    "path": optional_path.clone(),
                    "limit": {"type": "integer", "minimum": 1, "maximum": crate::index::LIMIT}
                }),
                &["query"],
            ),
            true,
            false,
        ),
        tool(
            "files_list",
            "List one directory with pagination and metadata (favorites first, then name).",
            schema(
                json!({"path": optional_path.clone(), "page": {"type": "integer", "minimum": 0, "maximum": MAX_PAGE}, "limit": {"type": "integer", "minimum": 1, "maximum": MAX_LIST}, "includeHidden": {"type": "boolean", "default": false}}),
                &[],
            ),
            true,
            false,
        ),
        tool(
            "files_stat",
            "Read metadata, ETag, file identity, tags and favorite state for a path; omit path for the root.",
            schema(json!({"path": optional_path.clone()}), &[]),
            true,
            false,
        ),
        tool(
            "files_get",
            "Read a file byte range as UTF-8 text or base64. Text ranges must not split a UTF-8 codepoint. Maximum 512 KiB per call.",
            schema(
                json!({"path": path.clone(), "offset": {"type": "integer", "minimum": 0, "default": 0}, "length": {"type": "integer", "minimum": 1, "maximum": MAX_GET_CONTENT, "default": DEFAULT_GET}, "encoding": {"type": "string", "enum": ["text", "base64"], "default": "text"}}),
                &["path"],
            ),
            true,
            false,
        ),
        tool(
            "files_grep",
            "Bounded literal text search (no regex) inside plain-text and Markdown files up to 1 MiB. Binary and larger files are skipped. Optional path restricts to a directory or single file; optional glob filters filenames (e.g. '*.md').",
            schema(
                json!({
                    "query": {"type": "string", "minLength": 1, "maxLength": 200, "description": "Literal text to search for"},
                    "path": optional_path,
                    "glob": {"type": "string", "maxLength": 64, "description": "Optional filename glob without '/' (e.g. '*.md', '*.cfg')"},
                    "caseSensitive": {"type": "boolean", "default": false},
                    "maxMatches": {"type": "integer", "minimum": 1, "maximum": super::grep::MAX_MATCHES, "default": super::grep::DEFAULT_MATCHES},
                    "maxMatchesPerFile": {"type": "integer", "minimum": 1, "maximum": super::grep::MAX_MATCHES_PER_FILE, "default": super::grep::DEFAULT_MATCHES_PER_FILE}
                }),
                &["query"],
            ),
            true,
            false,
        ),
    ];
    if !scoped {
        tools.push(tool(
            "trash_list",
            "List items in the user's trash with pagination (newest first). Permanent deletion is not available.",
            schema(
                json!({
                    "page": {"type": "integer", "minimum": 0, "maximum": MAX_PAGE},
                    "limit": {"type": "integer", "minimum": 1, "maximum": MAX_TRASH_LIST, "default": 50}
                }),
                &[],
            ),
            true,
            false,
        ));
    }
    if read_only {
        return tools;
    }
    tools.extend([
        tool(
            "files_put",
            "Create a text or base64 file up to 4 MiB. Use files_upload_start/chunk/finish for larger files. Without expectedEtag, creation fails if the path exists. With expectedEtag, atomically replace only that version. Confirm with the user first.",
            schema(
                json!({"path": path.clone(), "content": {"type": "string"}, "encoding": {"type": "string", "enum": ["text", "base64"], "default": "text"}, "expectedEtag": {"type": "string", "pattern": "^[0-9a-fA-F]{32}$"}}),
                &["path", "content"],
            ),
            false,
            true,
        ),
        tool(
            "files_upload_start",
            "Start a chunked upload for files larger than 4 MiB. Returns an uploadId valid for 24 hours; send numbered parts with files_upload_chunk and commit with files_upload_finish.",
            schema(
                json!({"totalSize": {"type": "integer", "minimum": 0, "description": "Optional total file size in bytes for early quota check"}}),
                &[],
            ),
            false,
            false,
        ),
        tool(
            "files_upload_chunk",
            "Upload one numbered chunk (1..=10000, up to 4 MiB decoded) of an in-progress chunked upload. Re-sending the same part overwrites it.",
            schema(
                json!({
                    "uploadId": {"type": "string", "pattern": "^mcp-[0-9a-f]{32}$"},
                    "part": {"type": "integer", "minimum": 1, "maximum": crate::fs::MAX_CHUNKS},
                    "content": {"type": "string"},
                    "encoding": {"type": "string", "enum": ["text", "base64"], "default": "text"}
                }),
                &["uploadId", "part", "content"],
            ),
            false,
            false,
        ),
        tool(
            "files_upload_finish",
            "Assemble contiguous uploaded chunks (1..=N) atomically into path and remove the staging upload. Without expectedEtag, creation fails if path exists. With expectedEtag, atomically replace only that version. Confirm with the user first.",
            schema(
                json!({
                    "uploadId": {"type": "string", "pattern": "^mcp-[0-9a-f]{32}$"},
                    "path": path.clone(),
                    "expectedEtag": {"type": "string", "pattern": "^[0-9a-fA-F]{32}$"},
                    "totalSize": {"type": "integer", "minimum": 0, "description": "Optional expected total assembled size in bytes"},
                    "sha1": {"type": "string", "pattern": "^[0-9a-fA-F]{40}$", "description": "Optional expected SHA-1 checksum of the full assembled file"}
                }),
                &["uploadId", "path"],
            ),
            false,
            true,
        ),
        tool(
            "files_upload_abort",
            "Discard an in-progress chunked upload and free its staging space.",
            schema(
                json!({"uploadId": {"type": "string", "pattern": "^mcp-[0-9a-f]{32}$"}}),
                &["uploadId"],
            ),
            false,
            false,
        ),
        tool(
            "files_mkdir",
            "Create one directory; its parent must already exist.",
            schema(json!({"path": path.clone()}), &["path"]),
            false,
            false,
        ),
        tool(
            "files_move",
            "Move or rename a file or directory. Overwrite defaults to false; an allowed replacement goes to trash. Confirm with the user first.",
            schema(
                json!({"from": path.clone(), "to": path.clone(), "overwrite": {"type": "boolean", "default": false}}),
                &["from", "to"],
            ),
            false,
            true,
        ),
        tool(
            "files_copy",
            "Copy a file or directory with new identities. Overwrite defaults to false; an allowed replacement goes to trash. Confirm with the user first.",
            schema(
                json!({"from": path.clone(), "to": path.clone(), "overwrite": {"type": "boolean", "default": false}}),
                &["from", "to"],
            ),
            false,
            true,
        ),
        tool(
            "files_delete",
            "Move exactly the expected ETag version to trash; never permanently deletes. Confirm with the user first.",
            schema(
                json!({"path": path.clone(), "expectedEtag": {"type": "string", "pattern": "^[0-9a-fA-F]{32}$"}}),
                &["path", "expectedEtag"],
            ),
            false,
            true,
        ),
        tool(
            "files_set_tags",
            "Replace the normalized tags on a file or directory (at most 20 tags, 1 to 32 letters, digits, spaces, - or _). Pass an empty list to clear all tags.",
            schema(
                json!({
                    "path": path.clone(),
                    "tags": {
                        "type": "array",
                        "maxItems": crate::fs::MAX_TAGS,
                        "items": {"type": "string", "minLength": 1, "maxLength": crate::fs::MAX_TAG_LEN}
                    }
                }),
                &["path", "tags"],
            ),
            false,
            false,
        ),
        tool(
            "files_set_favorite",
            "Set or clear the favorite flag on a file or directory.",
            schema(
                json!({"path": path, "favorite": {"type": "boolean"}}),
                &["path", "favorite"],
            ),
            false,
            false,
        ),
    ]);
    if !scoped {
        tools.push(tool(
            "trash_restore",
            "Restore a trashed file or directory by its slot identifier from trash_list. Existing destinations are never overwritten (a '(restored)' suffix is used instead).",
            schema(
                json!({"slot": {"type": "string", "pattern": "^[0-9a-f]{32}$"}}),
                &["slot"],
            ),
            false,
            false,
        ));
    }
    tools
}

#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn fuzz_inputs(data: &[u8]) {
    let value = serde_json::from_slice::<Value>(data).unwrap_or(Value::Null);
    let _ = parse::<SearchInput>(value.clone());
    let _ = parse::<ListInput>(value.clone());
    let _ = parse::<StatInput>(value.clone());
    let _ = parse::<GetInput>(value.clone());
    let _ = parse::<PutInput>(value.clone());
    let _ = parse::<UploadStartInput>(value.clone());
    let _ = parse::<UploadChunkInput>(value.clone());
    let _ = parse::<UploadFinishInput>(value.clone());
    let _ = parse::<UploadAbortInput>(value.clone());
    let _ = parse::<PathInput>(value.clone());
    let _ = parse::<MoveInput>(value.clone());
    let _ = parse::<DeleteInput>(value.clone());
    let _ = parse::<SetTagsInput>(value.clone());
    let _ = parse::<SetFavoriteInput>(value.clone());
    let _ = parse::<TrashListInput>(value.clone());
    let _ = parse::<TrashRestoreInput>(value.clone());
    let _ = parse::<GrepInput>(value);
}

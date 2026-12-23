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

pub(crate) const MAX_CONTENT: usize = 512 * 1024;
const DEFAULT_GET: usize = 64 * 1024;
const MAX_LIST: usize = 500;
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
    let scope = match input.path.as_deref() {
        Some(p) => path(p, true)?,
        None => None,
    };
    let mut query = crate::index::Query::parse(&input.query);
    if query.is_empty() {
        return invalid("query has no searchable term or filter");
    }
    query.under = scope;
    let user = ctx.user.clone();
    run_blocking(move || {
        let root = user.root()?;
        if let Some(scope) = query.under.as_ref()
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
            "scope": query.under.as_ref().map(SafePath::as_str).unwrap_or(""),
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
    let length = bounded(input.length, DEFAULT_GET, MAX_CONTENT, "length")?;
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
        let wanted = usize::try_from((meta.size - offset).min(length as u64)).unwrap_or(0);
        let mut bytes = Vec::with_capacity(wanted);
        file.take(wanted as u64).read_to_end(&mut bytes)?;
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

async fn dav_call(
    ctx: &Context,
    method: Method,
    raw_path: &str,
    headers: Vec<(&str, String)>,
    body: Vec<u8>,
) -> Result<Response, CallError> {
    let mut builder = Request::builder().method(method).uri("/");
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let request = builder
        .body(Body::from(body))
        .map_err(|_| CallError::Invalid("could not build the internal request".into()))?;
    Ok(crate::dav::web_dav(ctx.app.clone(), ctx.user.clone(), ctx.origin.clone(), raw_path, request).await)
}

async fn put(ctx: &Context, input: PutInput) -> Result<Value, CallError> {
    let path = required_path(&input.path)?;
    let encoding = input.encoding.unwrap_or(ContentEncoding::Text);
    let bytes = match encoding {
        ContentEncoding::Text => input.content.into_bytes(),
        ContentEncoding::Base64 => {
            if input.content.len() > MAX_CONTENT.div_ceil(3) * 4 {
                return invalid("decoded content exceeds 512 KiB");
            }
            base64ct::Base64::decode_vec(&input.content)
                .map_err(|_| CallError::Invalid("invalid base64 content".into()))?
        }
    };
    if bytes.len() > MAX_CONTENT {
        return invalid("decoded content exceeds 512 KiB");
    }
    let precondition = match input.expected_etag.as_deref() {
        Some(value) => ("if-match", etag(value)?),
        None => ("if-none-match", "*".into()),
    };
    let size = bytes.len();
    let response = dav_call(
        ctx,
        Method::PUT,
        path.as_str(),
        vec![
            precondition,
            ("content-length", size.to_string()),
            ("content-type", "application/octet-stream".into()),
        ],
        bytes,
    )
    .await?;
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
    Ok(json!({
        "path": path.as_str(),
        "created": status == StatusCode::CREATED,
        "size": size,
        "etag": raw_etag.trim_matches('"'),
        "fileId": fileid,
    }))
}

async fn mkdir(ctx: &Context, input: PathInput) -> Result<Value, CallError> {
    let path = required_path(&input.path)?;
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

pub(crate) async fn call(ctx: &Context, name: &str, arguments: Value) -> Result<Value, CallError> {
    match name {
        "files_search" => search(ctx, parse(arguments)?).await,
        "files_list" => list(ctx, parse(arguments)?).await,
        "files_stat" => stat(ctx, parse(arguments)?).await,
        "files_get" => get(ctx, parse(arguments)?).await,
        "files_put" => put(ctx, parse(arguments)?).await,
        "files_mkdir" => mkdir(ctx, parse(arguments)?).await,
        "files_move" => move_copy(ctx, parse(arguments)?, false).await,
        "files_copy" => move_copy(ctx, parse(arguments)?, true).await,
        "files_delete" => delete(ctx, parse(arguments)?).await,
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
pub(crate) fn tool_list() -> Vec<Value> {
    let path = json!({"type": "string", "description": "Relative path; leading and trailing slashes are ignored"});
    let optional_path = json!({"type": "string", "description": "Relative directory; omit for the user root"});
    vec![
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
                json!({"path": path.clone(), "offset": {"type": "integer", "minimum": 0, "default": 0}, "length": {"type": "integer", "minimum": 1, "maximum": MAX_CONTENT, "default": DEFAULT_GET}, "encoding": {"type": "string", "enum": ["text", "base64"], "default": "text"}}),
                &["path"],
            ),
            true,
            false,
        ),
        tool(
            "files_put",
            "Create a text or base64 file up to 512 KiB. Without expectedEtag, creation fails if the path exists. With expectedEtag, atomically replace only that version. Confirm with the user first.",
            schema(
                json!({"path": path.clone(), "content": {"type": "string"}, "encoding": {"type": "string", "enum": ["text", "base64"], "default": "text"}, "expectedEtag": {"type": "string", "pattern": "^[0-9a-fA-F]{32}$"}}),
                &["path", "content"],
            ),
            false,
            true,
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
    ]
}

#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn fuzz(data: &[u8]) {
    let value = serde_json::from_slice::<Value>(data).unwrap_or(Value::Null);
    let _ = parse::<SearchInput>(value.clone());
    let _ = parse::<ListInput>(value.clone());
    let _ = parse::<StatInput>(value.clone());
    let _ = parse::<GetInput>(value.clone());
    let _ = parse::<PutInput>(value.clone());
    let _ = parse::<PathInput>(value.clone());
    let _ = parse::<MoveInput>(value.clone());
    let _ = parse::<DeleteInput>(value);
}

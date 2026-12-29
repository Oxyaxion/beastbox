use super::tools::{MAX_GET_CONTENT, MAX_PUT_CONTENT};
use super::*;
use crate::http::Settings;
use crate::http::tests::{A, Env, basic, call, env, env_with, token};
use axum::http::StatusCode;
use base64ct::Encoding as _;
use serde_json::{Value, json};

const B: (&str, &str) = ("host", "files.beta.example");

fn mcp_env() -> Env {
    env_with(Settings {
        mcp: vec![("alpha".into(), true), ("beta".into(), true)],
        ..Settings::default()
    })
}

fn auth(e: &Env, tenant: &str) -> String {
    format!("Bearer {}", token(e, tenant))
}

async fn raw(e: &Env, host: &str, authorization: &str, content_type: &str, body: &str) -> (StatusCode, Value) {
    let (status, _, text) = call(
        &e.app,
        "POST",
        "/mcp",
        &[
            ("host", host),
            ("authorization", authorization),
            ("content-type", content_type),
        ],
        body,
    )
    .await;
    let value = serde_json::from_str(&text).unwrap_or(Value::Null);
    (status, value)
}

async fn rpc(e: &Env, host: &str, authorization: &str, body: Value) -> (StatusCode, Value) {
    raw(e, host, authorization, "application/json", &body.to_string()).await
}

async fn tool(e: &Env, host: &str, authorization: &str, name: &str, arguments: Value) -> Value {
    rpc(
        e,
        host,
        authorization,
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }),
    )
    .await
    .1
}

fn structured(response: &Value) -> Value {
    response["result"]["structuredContent"].clone()
}

fn succeeded(response: &Value) -> Value {
    assert_eq!(response["result"]["isError"], false, "{response}");
    structured(response)
}

fn failed(response: &Value) -> Value {
    assert_eq!(response["result"]["isError"], true, "{response}");
    structured(response)
}

fn error_status(response: &Value) -> u16 {
    failed(response)["error"]["status"].as_u64().unwrap() as u16
}

async fn put(e: &Env, authorization: &str, path: &str, content: &str) -> Value {
    tool(
        e,
        A.1,
        authorization,
        "files_put",
        json!({"path": path, "content": content}),
    )
    .await
}

async fn create(e: &Env, authorization: &str, path: &str, content: &str) -> Value {
    succeeded(&put(e, authorization, path, content).await)
}

async fn mkdir(e: &Env, authorization: &str, path: &str) -> Value {
    tool(e, A.1, authorization, "files_mkdir", json!({"path": path})).await
}

#[tokio::test]
async fn protocol_discovery_and_transport_refusals() {
    let disabled = env();
    let disabled_auth = auth(&disabled, "alpha");
    assert_eq!(
        rpc(
            &disabled,
            A.1,
            &disabled_auth,
            json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
        )
        .await
        .0,
        StatusCode::NOT_FOUND
    );

    let e = mcp_env();
    let tok = token(&e, "alpha");
    let authorization = format!("Bearer {tok}");
    let (st_unauth, h_unauth, _) = call(
        &e.app,
        "POST",
        "/mcp",
        &[A, ("content-type", "application/json")],
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
    )
    .await;
    assert_eq!(st_unauth, StatusCode::UNAUTHORIZED);
    assert!(h_unauth["www-authenticate"].to_str().unwrap().starts_with("Bearer "));
    // Human password and HTTP Basic (even with a valid app key) are refused on /mcp.
    for refused in [
        "Bearer pw-alice".to_owned(),
        basic("alice", "pw-alice"),
        basic("alice", &tok),
    ] {
        assert_eq!(
            rpc(&e, A.1, &refused, json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
    // A web session is not an app password (neither as Cookie nor as Bearer), and revocation takes effect immediately.
    let login = call(&e.app, "POST", "/login", &[A], "user=alice&password=pw-alice").await;
    let cookie = login.1["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let session_secret = cookie.split_once('=').unwrap().1;
    assert_eq!(
        call(
            &e.app,
            "POST",
            "/mcp",
            &[A, ("cookie", cookie.as_str()), ("content-type", "application/json")],
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        rpc(
            &e,
            A.1,
            &format!("Bearer {session_secret}"),
            json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    let tenant = e.state.registry.by_name("alpha").unwrap();
    let revoked = crate::auth::new_app_password(&e.state.db, &tenant, "alice", "mcp-revoke").unwrap();
    let row = e
        .state
        .db
        .token_list(&tenant, "alice")
        .unwrap()
        .into_iter()
        .find(|row| row.label == "mcp-revoke")
        .unwrap();
    assert!(e.state.db.token_delete(&tenant, "alice", &row.token_id).unwrap());
    let revoked = format!("Bearer {revoked}");
    assert_eq!(
        rpc(&e, A.1, &revoked, json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );

    assert_eq!(
        raw(&e, A.1, &authorization, "text/plain", "{}").await.0,
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );
    for origin in ["https://evil.example", "null"] {
        assert_eq!(
            call(
                &e.app,
                "POST",
                "/mcp",
                &[
                    A,
                    ("authorization", authorization.as_str()),
                    ("content-type", "application/json"),
                    ("origin", origin),
                ],
                r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        call(
            &e.app,
            "POST",
            "/mcp",
            &[
                A,
                ("authorization", authorization.as_str()),
                ("content-type", "application/json"),
                ("origin", "https://files.alpha.example"),
            ],
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        call(
            &e.app,
            "POST",
            "/mcp",
            &[
                A,
                ("authorization", authorization.as_str()),
                ("content-type", "application/json"),
                ("origin", "https://files.alpha.example"),
                ("origin", "https://evil.example"),
            ],
            "{}",
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        call(
            &e.app,
            "GET",
            "/mcp",
            &[A, ("authorization", authorization.as_str())],
            ""
        )
        .await
        .0,
        StatusCode::METHOD_NOT_ALLOWED
    );

    let (status, parsed) = raw(&e, A.1, &authorization, "application/json", "{").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(parsed["error"]["code"], -32700);
    let (_, unknown) = rpc(
        &e,
        A.1,
        &authorization,
        json!({"jsonrpc": "2.0", "id": "x", "method": "unknown"}),
    )
    .await;
    assert_eq!(unknown["error"]["code"], -32601);
    let (_, wrong_version) = rpc(
        &e,
        A.1,
        &authorization,
        json!({"jsonrpc": "1.0", "id": 1, "method": "ping"}),
    )
    .await;
    assert_eq!(wrong_version["error"]["code"], -32600);

    let (_, initialized) = rpc(
        &e,
        A.1,
        &authorization,
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"},
            },
        }),
    )
    .await;
    assert_eq!(initialized["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(initialized["result"]["serverInfo"]["name"], "beastbox");
    assert!(
        initialized["result"]["instructions"]
            .as_str()
            .unwrap()
            .contains("untrusted data")
    );

    let (_, negotiated) = rpc(
        &e,
        A.1,
        &authorization,
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2099-01-01", "capabilities": {}, "clientInfo": {}},
        }),
    )
    .await;
    assert_eq!(negotiated["result"]["protocolVersion"], LATEST_PROTOCOL);

    let (_, discovered) = rpc(
        &e,
        A.1,
        &authorization,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
    )
    .await;
    let tools = discovered["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 18);
    assert!(tools.iter().all(|t| t["inputSchema"]["additionalProperties"] == false));
    let search = tools.iter().find(|t| t["name"] == "files_search").unwrap();
    let query_desc = search["inputSchema"]["properties"]["query"]["description"]
        .as_str()
        .unwrap();
    assert!(query_desc.contains("is:fav") && query_desc.contains("type:folder"));
    let delete = tools.iter().find(|t| t["name"] == "files_delete").unwrap();
    assert_eq!(delete["annotations"]["destructiveHint"], true);
    assert_eq!(delete["annotations"]["openWorldHint"], false);

    // A write notification is acknowledged but never executed.
    let (status, _) = rpc(
        &e,
        A.1,
        &authorization,
        json!({
            "jsonrpc": "2.0", "method": "tools/call",
            "params": {"name": "files_put", "arguments": {"path": "notification.txt", "content": "no"}},
        }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert!(!e.a_root.path().join("alice/notification.txt").exists());

    let mut bad_version = call(
        &e.app,
        "POST",
        "/mcp",
        &[
            A,
            ("authorization", authorization.as_str()),
            ("content-type", "application/json"),
            ("mcp-protocol-version", "2099-01-01"),
        ],
        "{}",
    )
    .await;
    assert_eq!(bad_version.0, StatusCode::BAD_REQUEST);
    bad_version = call(
        &e.app,
        "POST",
        "/mcp",
        &[
            A,
            ("authorization", authorization.as_str()),
            ("content-type", "application/json"),
        ],
        &" ".repeat(MAX_BODY + 1),
    )
    .await;
    assert_eq!(bad_version.0, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn crud_and_recursive_scoped_search() {
    let e = mcp_env();
    let authorization = auth(&e, "alpha");
    for dir in ["Docs", "Docs/2024", "Archives"] {
        assert_eq!(succeeded(&mkdir(&e, &authorization, dir).await)["created"], true);
    }
    let created = create(&e, &authorization, "Docs/2024/rapport.txt", "hello").await;
    let first_etag = created["etag"].as_str().unwrap().to_owned();
    assert_eq!(first_etag.len(), 32);
    assert!(created["fileId"].is_u64());
    create(&e, &authorization, "Docs/rapport-home.txt", "home").await;
    create(&e, &authorization, "Archives/rapport.txt", "archive").await;

    // Without an ETag, PUT is create-only; replacement requires the current version.
    assert_eq!(
        error_status(&put(&e, &authorization, "Docs/2024/rapport.txt", "blind").await),
        412
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &authorization,
                "files_put",
                json!({"path": "Docs/2024/rapport.txt", "content": "blind", "expectedEtag": "00".repeat(16)}),
            )
            .await,
        ),
        412
    );
    let replaced = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_put",
            json!({"path": "Docs/2024/rapport.txt", "content": "updated", "expectedEtag": first_etag.to_ascii_uppercase()}),
        )
        .await,
    );
    assert_eq!(replaced["created"], false);
    assert_eq!(replaced["fileId"], created["fileId"]);
    let current_etag = replaced["etag"].as_str().unwrap().to_owned();
    assert_ne!(current_etag, first_etag);

    let read = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_get",
            json!({"path": "Docs/2024/rapport.txt"}),
        )
        .await,
    );
    assert_eq!(read["content"], "updated");
    assert_eq!(read["etag"], current_etag);
    let metadata = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_stat",
            json!({"path": "Docs/2024/rapport.txt"}),
        )
        .await,
    );
    assert_eq!(metadata["etag"], current_etag);
    assert_eq!(metadata["fileId"], created["fileId"]);
    assert_eq!(read["fileId"], metadata["fileId"]);
    assert_eq!(metadata["isFile"], true);

    for (scope, expected) in [(None, 3), (Some("Docs"), 2), (Some("Docs/2024"), 1)] {
        let found = succeeded(
            &tool(
                &e,
                A.1,
                &authorization,
                "files_search",
                json!({"query": "rapport", "path": scope, "limit": 200}),
            )
            .await,
        );
        let hits = found["hits"].as_array().unwrap();
        assert_eq!(hits.len(), expected, "scope {scope:?}: {found}");
        if let Some(scope) = scope {
            assert!(hits.iter().all(|h| h["path"].as_str().unwrap().starts_with(scope)));
        }
    }
    let path_match = succeeded(&tool(&e, A.1, &authorization, "files_search", json!({"query": "docs 2024"})).await);
    let path_hits: Vec<&str> = path_match["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["path"].as_str().unwrap())
        .collect();
    assert_eq!(path_hits, ["Docs/2024"]);

    for scope in ["missing", "Docs/rapport-home.txt"] {
        assert_eq!(
            error_status(
                &tool(
                    &e,
                    A.1,
                    &authorization,
                    "files_search",
                    json!({"query": "rapport", "path": scope}),
                )
                .await,
            ),
            404
        );
    }

    let first_page = succeeded(&tool(&e, A.1, &authorization, "files_list", json!({"limit": 1, "page": 0})).await);
    let second_page = succeeded(&tool(&e, A.1, &authorization, "files_list", json!({"limit": 1, "page": 1})).await);
    assert_eq!(first_page["entries"].as_array().unwrap().len(), 1);
    assert_eq!(first_page["hasMore"], true);
    assert_ne!(first_page["entries"][0]["path"], second_page["entries"][0]["path"]);

    let moved = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_move",
            json!({"from": "Docs/2024/rapport.txt", "to": "Docs/2024/deplace.txt"}),
        )
        .await,
    );
    assert_eq!(moved["replaced"], false);
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &authorization,
                "files_get",
                json!({"path": "Docs/2024/rapport.txt"})
            )
            .await,
        ),
        404
    );
    let copied = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_copy",
            json!({"from": "Docs/2024/deplace.txt", "to": "Archives/copie.txt"}),
        )
        .await,
    );
    assert_eq!(copied["copied"], true);
    let source = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_stat",
            json!({"path": "Docs/2024/deplace.txt"}),
        )
        .await,
    );
    let destination = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_stat",
            json!({"path": "Archives/copie.txt"}),
        )
        .await,
    );
    assert_ne!(source["fileId"], destination["fileId"]);

    // Existing destinations are never overwritten by default.
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &authorization,
                "files_move",
                json!({"from": "Docs/rapport-home.txt", "to": "Archives/copie.txt"}),
            )
            .await,
        ),
        412
    );
    let intact = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_get",
            json!({"path": "Archives/copie.txt"}),
        )
        .await,
    );
    assert_eq!(intact["content"], "updated");

    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &authorization,
                "files_delete",
                json!({"path": "Archives/copie.txt", "expectedEtag": first_etag}),
            )
            .await,
        ),
        412
    );
    let deleted = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_delete",
            json!({"path": "Archives/copie.txt", "expectedEtag": destination["etag"]}),
        )
        .await,
    );
    assert_eq!(deleted["trashed"], true);
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &authorization,
                "files_stat",
                json!({"path": "Archives/copie.txt"})
            )
            .await,
        ),
        404
    );
    assert!(std::fs::read_dir(e.a_root.path().join("alice/.trash")).unwrap().count() >= 1);
}

#[tokio::test]
async fn ranges_binary_and_size_boundaries() {
    let e = mcp_env();
    let authorization = auth(&e, "alpha");
    let binary = [0, 0x9f, 0x92, 0x96];
    let encoded = base64ct::Base64::encode_string(&binary);
    succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_put",
            json!({"path": "binary.dat", "content": encoded, "encoding": "base64"}),
        )
        .await,
    );
    assert_eq!(
        error_status(&tool(&e, A.1, &authorization, "files_get", json!({"path": "binary.dat"})).await),
        415
    );
    let range = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_get",
            json!({"path": "binary.dat", "offset": 1, "length": 2, "encoding": "base64"}),
        )
        .await,
    );
    assert_eq!(
        base64ct::Base64::decode_vec(range["content"].as_str().unwrap()).unwrap(),
        [0x9f, 0x92]
    );
    assert_eq!(range["truncated"], true);
    let empty = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_get",
            json!({"path": "binary.dat", "offset": 4, "encoding": "base64"}),
        )
        .await,
    );
    assert_eq!(empty["content"], "");
    assert_eq!(empty["truncated"], false);
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &authorization,
                "files_get",
                json!({"path": "binary.dat", "offset": 5})
            )
            .await,
        ),
        416
    );

    create(&e, &authorization, "unicode.txt", "aé😀z").await;
    let aligned = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_get",
            json!({"path": "unicode.txt", "offset": 1, "length": 2}),
        )
        .await,
    );
    assert_eq!(aligned["content"], "é");
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &authorization,
                "files_get",
                json!({"path": "unicode.txt", "offset": 2, "length": 1})
            )
            .await,
        ),
        415
    );

    for arguments in [
        json!({"path": "unicode.txt", "length": 0}),
        json!({"path": "unicode.txt", "length": MAX_GET_CONTENT + 1}),
        json!({"path": "unicode.txt", "unknown": true}),
    ] {
        let response = tool(&e, A.1, &authorization, "files_get", arguments).await;
        assert_eq!(response["error"]["code"], -32602, "{response}");
    }
    let bad_base64 = tool(
        &e,
        A.1,
        &authorization,
        "files_put",
        json!({"path": "bad", "content": "!!!", "encoding": "base64"}),
    )
    .await;
    assert_eq!(bad_base64["error"]["code"], -32602);
    let too_big = put(&e, &authorization, "big.txt", &"x".repeat(MAX_PUT_CONTENT + 1)).await;
    assert_eq!(too_big["error"]["code"], -32602);
    assert!(!e.a_root.path().join("alice/big.txt").exists());
    let exact = put(&e, &authorization, "exact.txt", &"x".repeat(MAX_PUT_CONTENT)).await;
    assert_eq!(succeeded(&exact)["size"], MAX_PUT_CONTENT);
    let max_read = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_get",
            json!({"path": "exact.txt", "length": MAX_GET_CONTENT}),
        )
        .await,
    );
    assert_eq!(max_read["length"], MAX_GET_CONTENT);
    assert_eq!(max_read["truncated"], true);
}

#[tokio::test]
async fn isolation_read_only_and_hostile_inputs() {
    let e = mcp_env();
    let alpha = auth(&e, "alpha");
    create(&e, &alpha, "secret.txt", "ALICE-MARKER").await;

    // Same account name on the other tenant, and alpha's token sent to beta, are isolated.
    let beta = auth(&e, "beta");
    let beta_read = tool(&e, B.1, &beta, "files_get", json!({"path": "secret.txt"})).await;
    assert_eq!(error_status(&beta_read), 404);
    let cross = rpc(&e, B.1, &alpha, json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})).await;
    assert_eq!(cross.0, StatusCode::UNAUTHORIZED);

    // Bob has a sibling root in alpha; no path or search may reach Alice's marker.
    let tenant = e.state.registry.by_name("alpha").unwrap();
    std::fs::create_dir(e.a_root.path().join("bob")).unwrap();
    crate::fs::Root::open_dir(&e.a_root.path().join("bob"))
        .unwrap()
        .ensure_layout()
        .unwrap();
    e.state.db.user_add(&tenant, "bob", "h", false).unwrap();
    let bob = format!(
        "Bearer {}",
        crate::auth::new_app_password(&e.state.db, &tenant, "bob", "test").unwrap(),
    );
    for name in ["files_get", "files_stat"] {
        let response = tool(&e, A.1, &bob, name, json!({"path": "secret.txt"})).await;
        assert_eq!(error_status(&response), 404);
    }
    let found = succeeded(&tool(&e, A.1, &bob, "files_search", json!({"query": "secret"})).await);
    assert_eq!(found["hits"].as_array().unwrap().len(), 0);

    for hostile in ["..", "../alice/secret.txt", "/../x", ".trash/x", "a\\b", "a\0b", "a//b"] {
        for name in ["files_get", "files_put", "files_delete"] {
            let arguments = match name {
                "files_put" => json!({"path": hostile, "content": "attack"}),
                "files_delete" => json!({"path": hostile, "expectedEtag": "00".repeat(16)}),
                _ => json!({"path": hostile}),
            };
            let response = tool(&e, A.1, &alpha, name, arguments).await;
            assert_eq!(response["error"]["code"], -32602, "{name} {hostile:?}: {response}");
        }
    }
    assert_eq!(
        std::fs::read(e.a_root.path().join("alice/secret.txt")).unwrap(),
        b"ALICE-MARKER"
    );

    let ro = env_with(Settings {
        read_only: true,
        mcp: vec![("alpha".into(), true)],
        ..Settings::default()
    });
    let ro_auth = auth(&ro, "alpha");
    std::fs::write(ro.a_root.path().join("alice/existing.txt"), b"old").unwrap();
    let read = succeeded(&tool(&ro, A.1, &ro_auth, "files_get", json!({"path": "existing.txt"})).await);
    assert_eq!(read["content"], "old");
    let etag = read["etag"].as_str().unwrap().to_owned();
    assert_eq!(error_status(&put(&ro, &ro_auth, "new.txt", "new").await), 503);
    assert_eq!(error_status(&mkdir(&ro, &ro_auth, "new-folder").await), 503);
    assert_eq!(
        error_status(
            &tool(
                &ro,
                A.1,
                &ro_auth,
                "files_delete",
                json!({"path": "existing.txt", "expectedEtag": etag})
            )
            .await,
        ),
        503
    );
    assert_eq!(
        std::fs::read(ro.a_root.path().join("alice/existing.txt")).unwrap(),
        b"old"
    );
    assert!(!ro.a_root.path().join("alice/new.txt").exists());
}

#[tokio::test]
async fn concurrent_writes_with_the_same_etag_have_one_winner() {
    let e = mcp_env();
    let authorization = auth(&e, "alpha");
    let created = create(&e, &authorization, "race.txt", "old").await;
    let etag = created["etag"].as_str().unwrap().to_owned();
    let request = |content: &'static str| {
        let e = &e;
        let authorization = &authorization;
        let etag = &etag;
        async move {
            tool(
                e,
                A.1,
                authorization,
                "files_put",
                json!({"path": "race.txt", "content": content, "expectedEtag": etag}),
            )
            .await
        }
    };
    let (a, b) = tokio::join!(request("A"), request("B"));
    let results = [a, b];
    assert_eq!(
        results.iter().filter(|r| r["result"]["isError"] == false).count(),
        1,
        "{results:?}"
    );
    assert_eq!(
        results
            .iter()
            .filter(|r| r["result"]["isError"] == true && structured(r)["error"]["status"] == 412)
            .count(),
        1,
        "{results:?}"
    );
    let final_content = std::fs::read(e.a_root.path().join("alice/race.txt")).unwrap();
    assert!(final_content == b"A" || final_content == b"B");
}

#[tokio::test]
async fn protocol_edge_cases() {
    let e = mcp_env();
    let authorization = auth(&e, "alpha");
    for (body, code) in [
        (json!({"jsonrpc": "2.0", "id": {}, "method": "ping"}), -32600),
        (
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"cursor": "next"}}),
            -32602,
        ),
        (
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"unknown": true}}),
            -32602,
        ),
        (
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": null}),
            -32602,
        ),
        (
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "", "arguments": {}}}),
            -32602,
        ),
        (
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "files_get", "arguments": []}}),
            -32602,
        ),
        (
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "unknown", "arguments": {}}}),
            -32602,
        ),
        (
            json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": [], "clientInfo": {}}}),
            -32602,
        ),
    ] {
        let (_, response) = rpc(&e, A.1, &authorization, body).await;
        assert_eq!(response["error"]["code"], code, "{response}");
    }
    let (_, null_id) = rpc(
        &e,
        A.1,
        &authorization,
        json!({"jsonrpc": "2.0", "id": null, "method": "ping"}),
    )
    .await;
    assert!(null_id.get("result").is_some());
    assert!(null_id["id"].is_null());
    let (_, without_params) = rpc(
        &e,
        A.1,
        &authorization,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
    )
    .await;
    assert_eq!(without_params["result"]["tools"].as_array().unwrap().len(), 18);
    let (status, _) = rpc(
        &e,
        A.1,
        &authorization,
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(
        call(
            &e.app,
            "POST",
            "/mcp",
            &[
                A,
                ("authorization", authorization.as_str()),
                ("content-type", "application/json"),
                ("mcp-protocol-version", "2025-06-18"),
                ("mcp-protocol-version", "2025-11-25"),
            ],
            "{}",
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn operation_and_argument_edges() {
    let e = mcp_env();
    let authorization = auth(&e, "alpha");
    let root = succeeded(&tool(&e, A.1, &authorization, "files_stat", json!({})).await);
    assert_eq!(root["path"], "");
    assert_eq!(root["isDir"], true);
    assert_eq!(error_status(&mkdir(&e, &authorization, "missing/child").await), 409);
    succeeded(&mkdir(&e, &authorization, "folder").await);
    assert_eq!(error_status(&mkdir(&e, &authorization, "folder").await), 405);
    assert_eq!(
        error_status(&tool(&e, A.1, &authorization, "files_get", json!({"path": "folder"})).await),
        405
    );

    create(&e, &authorization, "folder/source.txt", "source").await;
    create(&e, &authorization, "folder/destination.txt", "destination").await;
    let replaced = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_copy",
            json!({"from": "folder/source.txt", "to": "folder/destination.txt", "overwrite": true}),
        )
        .await,
    );
    assert_eq!(replaced["replaced"], true);
    let content = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_get",
            json!({"path": "folder/destination.txt"}),
        )
        .await,
    );
    assert_eq!(content["content"], "source");
    assert!(
        succeeded(
            &tool(
                &e,
                A.1,
                &authorization,
                "files_stat",
                json!({"path": "folder/source.txt"})
            )
            .await
        )["isFile"]
            == true
    );

    create(&e, &authorization, ".hidden", "hidden").await;
    let visible = succeeded(&tool(&e, A.1, &authorization, "files_list", json!({"path": ""})).await);
    assert!(
        !visible["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["path"] == ".hidden")
    );
    let hidden = succeeded(&tool(&e, A.1, &authorization, "files_list", json!({"includeHidden": true})).await);
    assert!(
        hidden["entries"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["path"] == ".hidden")
    );

    for (name, arguments) in [
        ("files_search", json!({"query": ""})),
        ("files_search", json!({"query": "x".repeat(201)})),
        ("files_search", json!({"query": "   "})),
        ("files_search", json!({"query": "x", "limit": 0})),
        ("files_search", json!({"query": "x", "limit": 201})),
        ("files_list", json!({"limit": 501})),
        ("files_list", json!({"page": 10_001})),
        ("files_put", json!({"path": "/", "content": "x"})),
        (
            "files_move",
            json!({"from": "folder/source.txt", "to": "folder/source.txt"}),
        ),
        (
            "files_delete",
            json!({"path": "folder/source.txt", "expectedEtag": "bad"}),
        ),
        ("files_delete", json!({"path": "/", "expectedEtag": "00".repeat(16)})),
    ] {
        let response = tool(&e, A.1, &authorization, name, arguments).await;
        assert_eq!(response["error"]["code"], -32602, "{name}: {response}");
    }
    let oversized_bytes = vec![b'x'; MAX_PUT_CONTENT + 1];
    let oversized = base64ct::Base64::encode_string(&oversized_bytes);
    let response = tool(
        &e,
        A.1,
        &authorization,
        "files_put",
        json!({"path": "too-big", "content": oversized, "encoding": "base64"}),
    )
    .await;
    assert_eq!(response["error"]["code"], -32602);
    assert!(!e.a_root.path().join("alice/too-big").exists());
}

#[tokio::test]
async fn account_page_shows_mcp_only_when_enabled() {
    let disabled = env();
    let login_off = call(&disabled.app, "POST", "/login", &[A], "user=alice&password=pw-alice").await;
    let cookie_off = login_off.1["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let page_off = call(
        &disabled.app,
        "GET",
        "/web/account",
        &[A, ("cookie", cookie_off.as_str())],
        "",
    )
    .await
    .2;
    assert!(!page_off.contains("id=\"mcp-label\""), "{page_off}");
    assert!(!page_off.contains("files.alpha.example/mcp"), "{page_off}");

    let enabled = mcp_env();
    let login_on = call(&enabled.app, "POST", "/login", &[A], "user=alice&password=pw-alice").await;
    let cookie_on = login_on.1["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let page_on = call(
        &enabled.app,
        "GET",
        "/web/account",
        &[A, ("cookie", cookie_on.as_str())],
        "",
    )
    .await
    .2;
    assert!(page_on.contains("Connect an AI agent (MCP)"), "{page_on}");
    assert!(page_on.contains("https://files.alpha.example/mcp"), "{page_on}");
    assert!(page_on.contains("id=\"mcp-label\""), "{page_on}");

    // Creating a key from the MCP form renders a ready-to-paste Bearer JSON config (no username)
    // and registers the revocable device in Connected devices.
    let csrf = page_on
        .split("name=\"csrf\" value=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let created_page = call(
        &enabled.app,
        "POST",
        "/web/account/tokens",
        &[A, ("cookie", cookie_on.as_str())],
        &format!("csrf={csrf}&for=mcp&label=Claude&password=pw-alice"),
    )
    .await
    .2;
    assert!(created_page.contains("mcpServers"), "{created_page}");
    assert!(
        created_page.contains("https://files.alpha.example/mcp"),
        "{created_page}"
    );
    assert!(created_page.contains("Bearer "), "{created_page}");
    assert!(created_page.contains("<strong>Claude</strong>"), "{created_page}");
    let bearer = created_page
        .split("Bearer ")
        .nth(1)
        .unwrap()
        .chars()
        .take(64)
        .collect::<String>();
    assert_eq!(bearer.len(), 64);
    let (st, ping) = rpc(
        &enabled,
        A.1,
        &format!("Bearer {bearer}"),
        json!({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(ping["result"], json!({}));
}

#[tokio::test]
async fn mutation_boundaries_and_edge_guards() {
    let e = mcp_env();
    let authorization = auth(&e, "alpha");

    // Valid MCP-Protocol-Version header is accepted.
    let (st, _, _) = call(
        &e.app,
        "POST",
        "/mcp",
        &[
            A,
            ("authorization", authorization.as_str()),
            ("content-type", "application/json"),
            ("mcp-protocol-version", LATEST_PROTOCOL),
        ],
        r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Numeric JSON-RPC IDs: both negative i64 and >i64::MAX u64 are valid.
    for id in [json!(-1), json!(u64::MAX)] {
        let (_, resp) = rpc(
            &e,
            A.1,
            &authorization,
            json!({"jsonrpc": "2.0", "id": id, "method": "ping"}),
        )
        .await;
        assert_eq!(resp["id"], id, "{resp}");
    }

    // Missing initialize params returns JSON-RPC -32602 (not +32602).
    let (_, bad_init) = rpc(
        &e,
        A.1,
        &authorization,
        json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
    )
    .await;
    assert_eq!(bad_init["error"]["code"], -32602, "{bad_init}");

    // initialize protocolVersion length boundary: 32 accepted (fallback), 33 and 34 refused.
    let (_, ok32) = rpc(
        &e,
        A.1,
        &authorization,
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "v".repeat(32), "capabilities": {}, "clientInfo": {}},
        }),
    )
    .await;
    assert_eq!(ok32["result"]["protocolVersion"], LATEST_PROTOCOL);
    for len in [33, 34] {
        let (_, bad) = rpc(
            &e,
            A.1,
            &authorization,
            json!({
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "v".repeat(len), "capabilities": {}, "clientInfo": {}},
            }),
        )
        .await;
        assert_eq!(bad["error"]["code"], -32602, "len={len}: {bad}");
    }

    // tools/call with omitted arguments defaults to `{}` (empty_object).
    let (_, omitted) = rpc(
        &e,
        A.1,
        &authorization,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "files_stat"}}),
    )
    .await;
    assert_eq!(succeeded(&omitted)["isDir"], true);

    // tools/call dispatch validation: empty name, 64-char name (reaches unknown tool), 65-char name, non-object args.
    for (params, expected_msg) in [
        (json!({"name": "", "arguments": {}}), "invalid tools/call params"),
        (json!({"name": "a".repeat(64), "arguments": {}}), "unknown tool"),
        (
            json!({"name": "a".repeat(65), "arguments": {}}),
            "invalid tools/call params",
        ),
        (
            json!({"name": "files_stat", "arguments": []}),
            "invalid tools/call params",
        ),
    ] {
        let (_, resp) = rpc(
            &e,
            A.1,
            &authorization,
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}),
        )
        .await;
        assert_eq!(resp["error"]["code"], -32602, "{resp}");
        assert_eq!(resp["error"]["message"], expected_msg, "{resp}");
    }

    // Default files_get length is 64 KiB (not 64 + 1024), and exact 4 MiB base64 write succeeds.
    let big65k = vec![b'z'; 64 * 1024 + 1];
    std::fs::write(e.a_root.path().join("alice/big65k.txt"), &big65k).unwrap();
    let g = succeeded(&tool(&e, A.1, &authorization, "files_get", json!({"path": "big65k.txt"})).await);
    assert_eq!(g["length"], 64 * 1024);
    assert_eq!(g["truncated"], true);
    let exact_b64 = base64ct::Base64::encode_string(&vec![b'b'; MAX_PUT_CONTENT]);
    let put_b64 = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_put",
            json!({"path": "max.bin", "content": exact_b64, "encoding": "base64"}),
        )
        .await,
    );
    assert_eq!(put_b64["size"], MAX_PUT_CONTENT);

    // Search query length boundary (200 ok, 201 refused) and exact `more` boundary against limit.
    for i in 1..=3 {
        create(&e, &authorization, &format!("item-{i}.txt"), "x").await;
    }
    let ok200 = succeeded(
        &tool(
            &e,
            A.1,
            &authorization,
            "files_search",
            json!({"query": "x".repeat(200)}),
        )
        .await,
    );
    assert_eq!(ok200["hits"].as_array().unwrap().len(), 0);
    let bad201 = tool(
        &e,
        A.1,
        &authorization,
        "files_search",
        json!({"query": "x".repeat(201)}),
    )
    .await;
    assert_eq!(bad201["error"]["code"], -32602);
    for (limit, want_len, want_more) in [(1, 1, true), (3, 3, false), (4, 3, false)] {
        let s = succeeded(
            &tool(
                &e,
                A.1,
                &authorization,
                "files_search",
                json!({"query": "item", "limit": limit}),
            )
            .await,
        );
        assert_eq!(s["hits"].as_array().unwrap().len(), want_len, "limit={limit}");
        assert_eq!(s["more"], want_more, "limit={limit}");
    }

    // List page exact MAX_PAGE (10_000) succeeds, and invalid-SafePath filename on disk increments `skipped`.
    std::fs::write(e.a_root.path().join("alice/bad\\name.txt"), b"x").unwrap();
    let max_page = succeeded(&tool(&e, A.1, &authorization, "files_list", json!({"page": 10_000})).await);
    assert_eq!(max_page["entries"].as_array().unwrap().len(), 0);
    let listed = succeeded(&tool(&e, A.1, &authorization, "files_list", json!({"limit": 100})).await);
    assert_eq!(listed["skipped"], 1);
}

#[tokio::test(start_paused = true)]
async fn large_body_limits_and_concurrency() {
    assert_eq!(SMALL_BODY, 262_144);
    assert_eq!(MAX_BODY, 6_291_456);
    assert_eq!(MAX_GET_CONTENT, 524_288);
    assert_eq!(MAX_PUT_CONTENT, 4_194_304);
    let e = mcp_env();
    let authorization = auth(&e, "alpha");
    let padded_ping = |len: usize| {
        let base = r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#;
        format!("{base}{}", " ".repeat(len - base.len()))
    };

    // Exact MAX_BODY with matching Content-Length succeeds.
    let exact_max = padded_ping(MAX_BODY);
    let max_len = MAX_BODY.to_string();
    let (st, _, _) = call(
        &e.app,
        "POST",
        "/mcp",
        &[
            A,
            ("authorization", authorization.as_str()),
            ("content-type", "application/json"),
            ("content-length", max_len.as_str()),
        ],
        &exact_max,
    )
    .await;
    assert_eq!(st, StatusCode::OK);

    // Saturate the large-body semaphore: small bodies (up to SMALL_BODY) still pass,
    // announced Content-Length > MAX_BODY fails fast with 413, and > SMALL_BODY waits then gets 503.
    let busy = e
        .state
        .mcp_large
        .acquire_many(e.state.mcp_large.available_permits() as u32)
        .await
        .unwrap();

    let over_len = (MAX_BODY + 1).to_string();
    let (st_fast_413, _, _) = call(
        &e.app,
        "POST",
        "/mcp",
        &[
            A,
            ("authorization", authorization.as_str()),
            ("content-type", "application/json"),
            ("content-length", over_len.as_str()),
        ],
        "",
    )
    .await;
    assert_eq!(st_fast_413, StatusCode::PAYLOAD_TOO_LARGE);

    let at_small = padded_ping(SMALL_BODY);
    let (st_small, _, _) = call(
        &e.app,
        "POST",
        "/mcp",
        &[
            A,
            ("authorization", authorization.as_str()),
            ("content-type", "application/json"),
        ],
        &at_small,
    )
    .await;
    assert_eq!(st_small, StatusCode::OK);

    let over_small = padded_ping(SMALL_BODY + 1);
    let (st_busy, hdr_busy, _) = call(
        &e.app,
        "POST",
        "/mcp",
        &[
            A,
            ("authorization", authorization.as_str()),
            ("content-type", "application/json"),
        ],
        &over_small,
    )
    .await;
    assert_eq!(st_busy, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(hdr_busy["retry-after"], "5");

    drop(busy);
    let (st_ok, _, _) = call(
        &e.app,
        "POST",
        "/mcp",
        &[
            A,
            ("authorization", authorization.as_str()),
            ("content-type", "application/json"),
        ],
        &over_small,
    )
    .await;
    assert_eq!(st_ok, StatusCode::OK);

    // Multi-frame large body acquires mcp_large only once (not once per frame), and a broken body stream returns 400.
    let _one = e.state.mcp_large.acquire().await.unwrap();
    let chunks: Vec<Result<axum::body::Bytes, std::io::Error>> = vec![
        Ok(axum::body::Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        )),
        Ok(axum::body::Bytes::from(vec![b' '; SMALL_BODY])),
        Ok(axum::body::Bytes::from(vec![b' '; 64])),
    ];
    let streamed = axum::http::Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(A.0, A.1)
        .header("authorization", authorization.as_str())
        .header("content-type", "application/json")
        .body(axum::body::Body::from_stream(futures_util::stream::iter(chunks)))
        .unwrap();
    let res = tower::ServiceExt::oneshot(e.app.clone(), streamed).await.unwrap();
    assert_eq!(res.status(), StatusCode::OK);

    let broken: Vec<Result<axum::body::Bytes, std::io::Error>> = vec![Err(std::io::Error::other("stream failed"))];
    let err_req = axum::http::Request::builder()
        .method("POST")
        .uri("/mcp")
        .header(A.0, A.1)
        .header("authorization", authorization.as_str())
        .header("content-type", "application/json")
        .body(axum::body::Body::from_stream(futures_util::stream::iter(broken)))
        .unwrap();
    let err_res = tower::ServiceExt::oneshot(e.app.clone(), err_req).await.unwrap();
    assert_eq!(err_res.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn chunked_upload_end_to_end_edges_and_isolation() {
    use sha1::{Digest as _, Sha1};

    let e = mcp_env();
    let alpha = auth(&e, "alpha");
    let beta = auth(&e, "beta");

    // Start a 5 MiB (> MAX_PUT_CONTENT) multi-part upload, send part 2 then part 1 (re-sending part 1),
    // and finish with totalSize + uppercase SHA-1 verification.
    let part1_bad = vec![0x11u8; 3 * 1024 * 1024];
    let part1 = vec![0xABu8; 3 * 1024 * 1024];
    let part2 = vec![0xCDu8; 2 * 1024 * 1024];
    let total = (part1.len() + part2.len()) as u64;
    let mut hasher = Sha1::new();
    hasher.update(&part1);
    hasher.update(&part2);
    let sha1_upper = crate::hex(&hasher.finalize()).to_ascii_uppercase();

    let started = succeeded(&tool(&e, A.1, &alpha, "files_upload_start", json!({"totalSize": total})).await);
    let upload_id = started["uploadId"].as_str().unwrap().to_owned();
    assert!(upload_id.starts_with("mcp-") && upload_id.len() == 36, "{upload_id}");
    assert_eq!(started["maxChunkBytes"], MAX_PUT_CONTENT);
    assert_eq!(started["maxParts"], crate::fs::MAX_CHUNKS);

    let c2 = succeeded(
        &tool(
            &e,
            A.1,
            &alpha,
            "files_upload_chunk",
            json!({
                "uploadId": upload_id,
                "part": 2,
                "content": base64ct::Base64::encode_string(&part2),
                "encoding": "base64",
            }),
        )
        .await,
    );
    assert_eq!(c2["part"], 2);
    assert_eq!(c2["size"], part2.len());

    // Missing part 1 -> 400 (non-contiguous), staging kept.
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &alpha,
                "files_upload_finish",
                json!({"uploadId": upload_id, "path": "large.bin"}),
            )
            .await,
        ),
        400
    );

    // Send part 1, then overwrite part 1 (idempotent retry).
    succeeded(
        &tool(
            &e,
            A.1,
            &alpha,
            "files_upload_chunk",
            json!({
                "uploadId": upload_id,
                "part": 1,
                "content": base64ct::Base64::encode_string(&part1_bad),
                "encoding": "base64",
            }),
        )
        .await,
    );
    let c1 = succeeded(
        &tool(
            &e,
            A.1,
            &alpha,
            "files_upload_chunk",
            json!({
                "uploadId": upload_id,
                "part": 1,
                "content": base64ct::Base64::encode_string(&part1),
                "encoding": "base64",
            }),
        )
        .await,
    );
    assert_eq!(c1["size"], part1.len());

    // Wrong totalSize and wrong SHA-1 both fail with 400 and leave staging intact.
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &alpha,
                "files_upload_finish",
                json!({"uploadId": upload_id, "path": "large.bin", "totalSize": total + 1}),
            )
            .await,
        ),
        400
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &alpha,
                "files_upload_finish",
                json!({"uploadId": upload_id, "path": "large.bin", "sha1": "00".repeat(20)}),
            )
            .await,
        ),
        400
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &alpha,
                "files_upload_finish",
                json!({"uploadId": upload_id, "path": "missing/large.bin"}),
            )
            .await,
        ),
        409
    );
    // A non-directory entry under .beastbox-uploads yields ENOTDIR (409), not 404.
    let not_dir_id = format!("mcp-{}", "1".repeat(32));
    let not_dir_path = e.a_root.path().join("alice/.beastbox-uploads").join(&not_dir_id);
    std::fs::write(&not_dir_path, b"not-a-dir").unwrap();
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &alpha,
                "files_upload_finish",
                json!({"uploadId": not_dir_id, "path": "large.bin"}),
            )
            .await,
        ),
        409
    );
    std::fs::remove_file(&not_dir_path).unwrap();
    assert!(!e.a_root.path().join("alice/large.bin").exists());

    // Another user (bob in alpha) and another tenant (alice in beta) cannot touch Alice's upload.
    let tenant = e.state.registry.by_name("alpha").unwrap();
    std::fs::create_dir(e.a_root.path().join("bob")).unwrap();
    crate::fs::Root::open_dir(&e.a_root.path().join("bob"))
        .unwrap()
        .ensure_layout()
        .unwrap();
    e.state.db.user_add(&tenant, "bob", "h", false).unwrap();
    let bob = format!(
        "Bearer {}",
        crate::auth::new_app_password(&e.state.db, &tenant, "bob", "test").unwrap(),
    );
    for (host, token) in [(A.1, bob.as_str()), (B.1, beta.as_str())] {
        assert_eq!(
            error_status(
                &tool(
                    &e,
                    host,
                    token,
                    "files_upload_chunk",
                    json!({"uploadId": upload_id, "part": 3, "content": "evil"}),
                )
                .await,
            ),
            404
        );
        assert_eq!(
            error_status(
                &tool(
                    &e,
                    host,
                    token,
                    "files_upload_finish",
                    json!({"uploadId": upload_id, "path": "stolen.bin"}),
                )
                .await,
            ),
            404
        );
        assert_eq!(
            error_status(&tool(&e, host, token, "files_upload_abort", json!({"uploadId": upload_id}),).await,),
            404
        );
    }

    // Finish succeeds, writes exact 5 MiB, cleans staging, and updates the search index.
    let finished = succeeded(
        &tool(
            &e,
            A.1,
            &alpha,
            "files_upload_finish",
            json!({
                "uploadId": upload_id,
                "path": "large.bin",
                "totalSize": total,
                "sha1": sha1_upper,
            }),
        )
        .await,
    );
    assert_eq!(finished["path"], "large.bin");
    assert_eq!(finished["created"], true);
    assert_eq!(finished["size"], total);
    let first_etag = finished["etag"].as_str().unwrap().to_owned();
    assert_eq!(first_etag.len(), 32);
    assert!(finished["fileId"].is_u64());
    let disk_bytes = std::fs::read(e.a_root.path().join("alice/large.bin")).unwrap();
    assert_eq!(disk_bytes.len() as u64, total);
    assert_eq!(&disk_bytes[..part1.len()], part1.as_slice());
    assert_eq!(&disk_bytes[part1.len()..], part2.as_slice());
    assert!(
        !e.a_root
            .path()
            .join("alice/.beastbox-uploads")
            .join(&upload_id)
            .exists()
    );
    let search = succeeded(&tool(&e, A.1, &alpha, "files_search", json!({"query": "large.bin"})).await);
    assert_eq!(search["hits"].as_array().unwrap().len(), 1);

    // Guarded replace via expectedEtag: create-only fails 412, wrong ETag fails 412, right ETag replaces.
    let up2 = succeeded(&tool(&e, A.1, &alpha, "files_upload_start", json!({})).await)["uploadId"]
        .as_str()
        .unwrap()
        .to_owned();
    succeeded(
        &tool(
            &e,
            A.1,
            &alpha,
            "files_upload_chunk",
            json!({"uploadId": up2, "part": 1, "content": "replaced-via-chunks"}),
        )
        .await,
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &alpha,
                "files_upload_finish",
                json!({"uploadId": up2, "path": "large.bin"}),
            )
            .await,
        ),
        412
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &alpha,
                "files_upload_finish",
                json!({"uploadId": up2, "path": "large.bin", "expectedEtag": "00".repeat(16)}),
            )
            .await,
        ),
        412
    );
    let replaced = succeeded(
        &tool(
            &e,
            A.1,
            &alpha,
            "files_upload_finish",
            json!({"uploadId": up2, "path": "large.bin", "expectedEtag": first_etag}),
        )
        .await,
    );
    assert_eq!(replaced["created"], false);
    assert_eq!(replaced["size"], "replaced-via-chunks".len());
    assert_eq!(replaced["fileId"], finished["fileId"]);
    assert_ne!(replaced["etag"], first_etag);
    assert_eq!(
        std::fs::read(e.a_root.path().join("alice/large.bin")).unwrap(),
        b"replaced-via-chunks"
    );

    // Abort deletes staging, and part bounds (0, MAX_CHUNKS, MAX_CHUNKS+1) + empty finish are checked.
    let up3 = succeeded(&tool(&e, A.1, &alpha, "files_upload_start", json!({})).await)["uploadId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &alpha,
                "files_upload_finish",
                json!({"uploadId": up3, "path": "empty.bin"}),
            )
            .await,
        ),
        400
    );
    assert_eq!(
        tool(
            &e,
            A.1,
            &alpha,
            "files_upload_chunk",
            json!({"uploadId": up3, "part": 0, "content": "x"}),
        )
        .await["error"]["code"],
        -32602
    );
    assert_eq!(
        tool(
            &e,
            A.1,
            &alpha,
            "files_upload_chunk",
            json!({"uploadId": up3, "part": crate::fs::MAX_CHUNKS + 1, "content": "x"}),
        )
        .await["error"]["code"],
        -32602
    );
    let max_part = succeeded(
        &tool(
            &e,
            A.1,
            &alpha,
            "files_upload_chunk",
            json!({"uploadId": up3, "part": crate::fs::MAX_CHUNKS, "content": "tail"}),
        )
        .await,
    );
    assert_eq!(max_part["part"], crate::fs::MAX_CHUNKS);
    let aborted = succeeded(&tool(&e, A.1, &alpha, "files_upload_abort", json!({"uploadId": up3})).await);
    assert_eq!(aborted["aborted"], true);
    assert!(!e.a_root.path().join("alice/.beastbox-uploads").join(&up3).exists());
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &alpha,
                "files_upload_chunk",
                json!({"uploadId": up3, "part": 1, "content": "late"}),
            )
            .await,
        ),
        404
    );

    // Invalid uploadIds (including WebDAV client upload IDs, uppercase, wrong length, traversal),
    // oversized chunk, bad SHA-1 format, and impossible totalSize (507).
    for bad_id in [
        "",
        "web-file-upload-1234",
        &"0".repeat(32),
        &format!("mcp-{}", "0".repeat(31)),
        &format!("mcp-{}", "0".repeat(33)),
        &format!("mcp-{}", "A".repeat(32)),
        &format!("mcp-{}", "g".repeat(32)),
        "mcp-../escape",
    ] {
        for (name, args) in [
            (
                "files_upload_chunk",
                json!({"uploadId": bad_id, "part": 1, "content": "x"}),
            ),
            ("files_upload_finish", json!({"uploadId": bad_id, "path": "out.txt"})),
            ("files_upload_abort", json!({"uploadId": bad_id})),
        ] {
            let r = tool(&e, A.1, &alpha, name, args).await;
            assert_eq!(r["error"]["code"], -32602, "{name} {bad_id:?}: {r}");
        }
    }
    let up4 = succeeded(&tool(&e, A.1, &alpha, "files_upload_start", json!({})).await)["uploadId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        tool(
            &e,
            A.1,
            &alpha,
            "files_upload_chunk",
            json!({"uploadId": up4, "part": 1, "content": "x".repeat(MAX_PUT_CONTENT + 1)}),
        )
        .await["error"]["code"],
        -32602
    );
    for bad_sha1 in ["0".repeat(39), "0".repeat(41), "g".repeat(40)] {
        assert_eq!(
            tool(
                &e,
                A.1,
                &alpha,
                "files_upload_finish",
                json!({"uploadId": up4, "path": "x.txt", "sha1": bad_sha1}),
            )
            .await["error"]["code"],
            -32602
        );
    }
    assert_eq!(
        error_status(&tool(&e, A.1, &alpha, "files_upload_start", json!({"totalSize": u64::MAX}),).await,),
        507
    );

    // Read-only mode refuses all four upload operations with 503.
    let ro = env_with(Settings {
        read_only: true,
        mcp: vec![("alpha".into(), true)],
        ..Settings::default()
    });
    let ro_auth = auth(&ro, "alpha");
    let fake_id = format!("mcp-{}", "0".repeat(32));
    for (name, args) in [
        ("files_upload_start", json!({})),
        (
            "files_upload_chunk",
            json!({"uploadId": fake_id, "part": 1, "content": "x"}),
        ),
        ("files_upload_finish", json!({"uploadId": fake_id, "path": "ro.bin"})),
        ("files_upload_abort", json!({"uploadId": fake_id})),
    ] {
        assert_eq!(error_status(&tool(&ro, A.1, &ro_auth, name, args).await), 503, "{name}");
    }
}

#[tokio::test]
async fn restricted_tokens_mcp_profiles_and_isolation() {
    let e = mcp_env();
    let t_alpha = e.state.registry.by_name("alpha").unwrap();
    let t_beta = e.state.registry.by_name("beta").unwrap();
    let sp = |s: &str| crate::fs::SafePath::new(s).unwrap();
    let mk_bearer = |t: &crate::tenant::TenantCtx, user: &str, label: &str, ro: bool, scope: Option<&str>| {
        let access = crate::auth::TokenAccess::new(ro, scope.into_iter().map(sp).collect());
        format!(
            "Bearer {}",
            crate::auth::new_app_password_with_access(&e.state.db, t, user, label, &access).unwrap()
        )
    };
    let full = mk_bearer(&t_alpha, "alice", "mcp-full", false, None);
    let ro = mk_bearer(&t_alpha, "alice", "mcp-ro", true, None);
    let scoped = mk_bearer(&t_alpha, "alice", "mcp-dir", false, Some("mcp"));
    let scoped_ro = mk_bearer(&t_alpha, "alice", "mcp-dir-ro", true, Some("mcp"));
    let beta_scoped = mk_bearer(&t_beta, "alice", "beta-mcp", false, Some("mcp"));

    // Seed files outside `mcp` and in sibling prefix `mcp2`.
    create(&e, &full, "out.txt", "secret").await;
    succeeded(&mkdir(&e, &full, "mcp2").await);
    create(&e, &full, "mcp2/sib.txt", "sib").await;

    // 1. initialize instructions advertise restrictions accurately.
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
    });
    let (_, init_full) = rpc(&e, A.1, &full, init_req.clone()).await;
    let (_, init_ro) = rpc(&e, A.1, &ro, init_req.clone()).await;
    let (_, init_sc) = rpc(&e, A.1, &scoped, init_req.clone()).await;
    let (_, init_sro) = rpc(&e, A.1, &scoped_ro, init_req).await;
    let ins = |v: &Value| v["result"]["instructions"].as_str().unwrap().to_owned();
    assert!(!ins(&init_full).contains("read-only") && !ins(&init_full).contains("restricted to folder"));
    assert!(ins(&init_ro).contains("This key is read-only.") && !ins(&init_ro).contains("restricted to folder"));
    assert!(!ins(&init_sc).contains("read-only") && ins(&init_sc).contains("This key is restricted to folder 'mcp'."));
    assert!(
        ins(&init_sro).contains("This key is read-only.")
            && ins(&init_sro).contains("This key is restricted to folder 'mcp'.")
    );

    // 2. tools/list omits write tools on read-only keys, trash tools on scoped keys, and keeps all 18 on full keys.
    let list_req = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}});
    let names = |v: Value| -> Vec<String> {
        v["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap().to_owned())
            .collect()
    };
    assert_eq!(names(rpc(&e, A.1, &full, list_req.clone()).await.1).len(), 18);
    assert_eq!(names(rpc(&e, A.1, &scoped, list_req.clone()).await.1).len(), 16);
    let expected_ro = vec![
        "files_search",
        "files_list",
        "files_stat",
        "files_get",
        "files_grep",
        "trash_list",
    ];
    let expected_sro = vec!["files_search", "files_list", "files_stat", "files_get", "files_grep"];
    assert_eq!(names(rpc(&e, A.1, &ro, list_req.clone()).await.1), expected_ro);
    assert_eq!(names(rpc(&e, A.1, &scoped_ro, list_req).await.1), expected_sro);

    // 3. Writable scoped key can create `mcp` and operate strictly inside it.
    succeeded(&mkdir(&e, &scoped, "mcp").await);
    succeeded(&mkdir(&e, &scoped, "mcp/sub").await);
    assert_eq!(error_status(&mkdir(&e, &scoped, "other").await), 403);
    assert_eq!(error_status(&mkdir(&e, &scoped, "mcp2/child").await), 403);

    let created = create(&e, &scoped, "mcp/a.txt", "hello").await;
    let a_etag = created["etag"].as_str().unwrap().to_owned();
    create(&e, &scoped, "mcp/sub/deep.txt", "deep").await;
    assert_eq!(error_status(&put(&e, &scoped, "out2.txt", "x").await), 403);
    assert_eq!(error_status(&put(&e, &scoped, "mcp", "x").await), 403);
    assert_eq!(error_status(&put(&e, &scoped, "mcp2/x.txt", "x").await), 403);

    // Scoped search defaults omitted path to `mcp`, refuses outside `mcp`, and allows narrowing inside `mcp/sub`.
    let s_def = succeeded(&tool(&e, A.1, &scoped, "files_search", json!({"query": "txt"})).await);
    assert_eq!(s_def["scope"], "mcp");
    let hit_paths: Vec<&str> = s_def["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["path"].as_str().unwrap())
        .collect();
    assert!(hit_paths.contains(&"mcp/a.txt") && hit_paths.contains(&"mcp/sub/deep.txt"));
    assert!(!hit_paths.contains(&"out.txt") && !hit_paths.contains(&"mcp2/sib.txt"));
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &scoped,
                "files_search",
                json!({"query": "txt", "path": "mcp2"})
            )
            .await
        ),
        403
    );
    let s_sub = succeeded(
        &tool(
            &e,
            A.1,
            &scoped,
            "files_search",
            json!({"query": "txt", "path": "mcp/sub"}),
        )
        .await,
    );
    assert_eq!(s_sub["scope"], "mcp/sub");
    assert_eq!(s_sub["hits"].as_array().unwrap().len(), 1);

    // list / stat / get boundaries on scoped key.
    assert_eq!(
        error_status(&tool(&e, A.1, &scoped, "files_list", json!({})).await),
        403
    );
    assert_eq!(
        error_status(&tool(&e, A.1, &scoped, "files_list", json!({"path": "mcp2"})).await),
        403
    );
    succeeded(&tool(&e, A.1, &scoped, "files_list", json!({"path": "mcp"})).await);
    assert_eq!(
        error_status(&tool(&e, A.1, &scoped, "files_stat", json!({})).await),
        403
    );
    assert_eq!(
        error_status(&tool(&e, A.1, &scoped, "files_stat", json!({"path": "out.txt"})).await),
        403
    );
    succeeded(&tool(&e, A.1, &scoped, "files_stat", json!({"path": "mcp"})).await);
    assert_eq!(
        error_status(&tool(&e, A.1, &scoped, "files_get", json!({"path": "out.txt"})).await),
        403
    );
    assert_eq!(
        error_status(&tool(&e, A.1, &scoped, "files_get", json!({"path": "mcp2/sib.txt"})).await),
        403
    );
    assert_eq!(
        succeeded(&tool(&e, A.1, &scoped, "files_get", json!({"path": "mcp/a.txt"})).await)["content"],
        "hello"
    );

    // copy / move / delete boundaries on scoped key.
    succeeded(
        &tool(
            &e,
            A.1,
            &scoped,
            "files_copy",
            json!({"from": "mcp/a.txt", "to": "mcp/b.txt"}),
        )
        .await,
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &scoped,
                "files_copy",
                json!({"from": "out.txt", "to": "mcp/stolen.txt"}),
            )
            .await
        ),
        403
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &scoped,
                "files_copy",
                json!({"from": "mcp/a.txt", "to": "out-copy.txt"}),
            )
            .await
        ),
        403
    );
    succeeded(
        &tool(
            &e,
            A.1,
            &scoped,
            "files_move",
            json!({"from": "mcp/b.txt", "to": "mcp/c.txt"}),
        )
        .await,
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &scoped,
                "files_move",
                json!({"from": "mcp/c.txt", "to": "escaped.txt"}),
            )
            .await
        ),
        403
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &scoped,
                "files_move",
                json!({"from": "mcp", "to": "mcp/renamed"}),
            )
            .await
        ),
        403
    );
    let c_etag = succeeded(&tool(&e, A.1, &scoped, "files_stat", json!({"path": "mcp/c.txt"})).await)["etag"]
        .as_str()
        .unwrap()
        .to_owned();
    let mcp_etag = succeeded(&tool(&e, A.1, &scoped, "files_stat", json!({"path": "mcp"})).await)["etag"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &scoped,
                "files_delete",
                json!({"path": "mcp", "expectedEtag": mcp_etag}),
            )
            .await
        ),
        403
    );
    succeeded(
        &tool(
            &e,
            A.1,
            &scoped,
            "files_delete",
            json!({"path": "mcp/c.txt", "expectedEtag": c_etag}),
        )
        .await,
    );

    // Chunked uploads on scoped key: finish into `mcp/` succeeds, outside `mcp/` returns 403.
    let up_id = succeeded(&tool(&e, A.1, &scoped, "files_upload_start", json!({})).await)["uploadId"]
        .as_str()
        .unwrap()
        .to_owned();
    succeeded(
        &tool(
            &e,
            A.1,
            &scoped,
            "files_upload_chunk",
            json!({"uploadId": up_id, "part": 1, "content": "big"}),
        )
        .await,
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &scoped,
                "files_upload_finish",
                json!({"uploadId": up_id, "path": "escaped.bin"}),
            )
            .await
        ),
        403
    );
    succeeded(
        &tool(
            &e,
            A.1,
            &scoped,
            "files_upload_finish",
            json!({"uploadId": up_id, "path": "mcp/big.bin"}),
        )
        .await,
    );

    // 4. Read-only keys (unscoped & scoped) refuse all 9 write tools with 403.
    let fake_id = format!("mcp-{}", "0".repeat(32));
    for key in [&ro, &scoped_ro] {
        for (name, args) in [
            ("files_put", json!({"path": "mcp/x.txt", "content": "x"})),
            ("files_upload_start", json!({})),
            (
                "files_upload_chunk",
                json!({"uploadId": fake_id, "part": 1, "content": "x"}),
            ),
            ("files_upload_finish", json!({"uploadId": fake_id, "path": "mcp/x.bin"})),
            ("files_upload_abort", json!({"uploadId": fake_id})),
            ("files_mkdir", json!({"path": "mcp/ro-dir"})),
            ("files_move", json!({"from": "mcp/a.txt", "to": "mcp/x.txt"})),
            ("files_copy", json!({"from": "mcp/a.txt", "to": "mcp/x.txt"})),
            ("files_delete", json!({"path": "mcp/a.txt", "expectedEtag": a_etag})),
        ] {
            assert_eq!(error_status(&tool(&e, A.1, key, name, args).await), 403, "{name}");
        }
    }
    // Read-only unscoped reads everywhere; read-only scoped reads only inside `mcp/`.
    assert_eq!(
        succeeded(&tool(&e, A.1, &ro, "files_get", json!({"path": "out.txt"})).await)["content"],
        "secret"
    );
    assert_eq!(
        succeeded(&tool(&e, A.1, &scoped_ro, "files_get", json!({"path": "mcp/a.txt"})).await)["content"],
        "hello"
    );
    assert_eq!(
        error_status(&tool(&e, A.1, &scoped_ro, "files_get", json!({"path": "out.txt"})).await),
        403
    );

    // 5. Cross-scope upload poisoning refused via MCP in both directions, and same-tenant user `bob` isolated.
    let full_up = succeeded(&tool(&e, A.1, &full, "files_upload_start", json!({})).await)["uploadId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &scoped,
                "files_upload_chunk",
                json!({"uploadId": full_up, "part": 1, "content": "x"})
            )
            .await
        ),
        403
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &scoped,
                "files_upload_finish",
                json!({"uploadId": full_up, "path": "mcp/x.bin"})
            )
            .await
        ),
        403
    );
    assert_eq!(
        error_status(&tool(&e, A.1, &scoped, "files_upload_abort", json!({"uploadId": full_up})).await),
        403
    );
    let sc_up = succeeded(&tool(&e, A.1, &scoped, "files_upload_start", json!({})).await)["uploadId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &full,
                "files_upload_chunk",
                json!({"uploadId": sc_up, "part": 1, "content": "x"})
            )
            .await
        ),
        403
    );
    assert_eq!(
        error_status(&tool(&e, A.1, &full, "files_upload_abort", json!({"uploadId": sc_up})).await),
        403
    );
    e.state.db.user_add(&t_alpha, "bob", "h", false).unwrap();
    std::fs::create_dir(e.a_root.path().join("bob")).unwrap();
    crate::fs::Root::open_dir(&e.a_root.path().join("bob"))
        .unwrap()
        .ensure_layout()
        .unwrap();
    let bob_scoped = mk_bearer(&t_alpha, "bob", "bob-mcp", false, Some("mcp"));
    assert_eq!(
        error_status(&tool(&e, A.1, &bob_scoped, "files_get", json!({"path": "mcp/a.txt"})).await),
        404
    );

    // 6. Multi-folder scope key (`llm` + `reboot/grub`): accesses both, searches both, refuses parent `reboot` and outside.
    succeeded(&mkdir(&e, &full, "llm").await);
    succeeded(&mkdir(&e, &full, "reboot").await);
    succeeded(&mkdir(&e, &full, "reboot/grub").await);
    create(&e, &full, "llm/model.txt", "m").await;
    create(&e, &full, "reboot/secret.txt", "s").await;
    create(&e, &full, "reboot/grub/cfg.txt", "g").await;
    let multi = format!(
        "Bearer {}",
        crate::auth::new_app_password_with_access(
            &e.state.db,
            &t_alpha,
            "alice",
            "multi",
            &crate::auth::TokenAccess::new(false, vec![sp("reboot/grub"), sp("llm")]),
        )
        .unwrap()
    );
    let (_, init_m) = rpc(
        &e,
        A.1,
        &multi,
        json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "initialize",
            "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}},
        }),
    )
    .await;
    assert!(
        ins(&init_m).contains("This key is restricted to folders: 'llm', 'reboot/grub'."),
        "{init_m}"
    );
    assert_eq!(
        succeeded(&tool(&e, A.1, &multi, "files_get", json!({"path": "llm/model.txt"})).await)["content"],
        "m"
    );
    assert_eq!(
        succeeded(&tool(&e, A.1, &multi, "files_get", json!({"path": "reboot/grub/cfg.txt"})).await)["content"],
        "g"
    );
    assert_eq!(
        error_status(&tool(&e, A.1, &multi, "files_list", json!({"path": "reboot"})).await),
        403
    );
    assert_eq!(
        error_status(&tool(&e, A.1, &multi, "files_get", json!({"path": "reboot/secret.txt"})).await),
        403
    );
    let ms = succeeded(&tool(&e, A.1, &multi, "files_search", json!({"query": "txt"})).await);
    assert_eq!(ms["scope"], "llm, reboot/grub");
    let mhits: Vec<&str> = ms["hits"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h["path"].as_str().unwrap())
        .collect();
    assert!(
        mhits.contains(&"llm/model.txt") && mhits.contains(&"reboot/grub/cfg.txt"),
        "{mhits:?}"
    );
    assert!(
        !mhits.contains(&"reboot/secret.txt") && !mhits.contains(&"out.txt"),
        "{mhits:?}"
    );

    // 7. Full key alongside restricted keys still writes outside `mcp/`, and beta key stays isolated.
    create(&e, &full, "still-full.txt", "ok").await;
    assert_eq!(
        rpc(
            &e,
            A.1,
            &beta_scoped,
            json!({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        error_status(&tool(&e, B.1, &beta_scoped, "files_get", json!({"path": "mcp/a.txt"})).await),
        404
    );
}

#[tokio::test]
async fn tags_and_favorites_tools() {
    let e = mcp_env();
    let full = auth(&e, "alpha");
    create(&e, &full, "note.md", "hello").await;
    succeeded(&mkdir(&e, &full, "docs").await);
    succeeded(&mkdir(&e, &full, "mcp").await);
    create(&e, &full, "mcp/a.txt", "scoped").await;

    // 1. Set, normalize, deduplicate tags on a file and a folder; search index updates immediately.
    let res = succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_set_tags",
            json!({"path": "note.md", "tags": ["  Projet-A ", "projet-a", "Été  2026"]}),
        )
        .await,
    );
    assert_eq!(res["path"], "note.md");
    assert_eq!(res["tags"], json!(["projet-a", "été 2026"]));
    assert!(res["etag"].as_str().is_some_and(|s| s.len() == 32));

    let st = succeeded(&tool(&e, A.1, &full, "files_stat", json!({"path": "note.md"})).await);
    assert_eq!(st["tags"], json!(["projet-a", "été 2026"]));
    let found = succeeded(&tool(&e, A.1, &full, "files_search", json!({"query": "tag:projet-a"})).await);
    assert_eq!(found["hits"].as_array().unwrap().len(), 1);
    assert_eq!(found["hits"][0]["path"], "note.md");

    let dir_tags = succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_set_tags",
            json!({"path": "docs", "tags": ["work"]}),
        )
        .await,
    );
    assert_eq!(dir_tags["tags"], json!(["work"]));

    // Exactly 20 tags succeeds; 21 and 22 (even duplicates) are refused.
    let exact20: Vec<String> = (0..20).map(|i| format!("t{i}")).collect();
    let r20 = succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_set_tags",
            json!({"path": "note.md", "tags": exact20}),
        )
        .await,
    );
    assert_eq!(r20["tags"].as_array().unwrap().len(), 20);

    // Clear tags with empty list.
    let cleared = succeeded(&tool(&e, A.1, &full, "files_set_tags", json!({"path": "note.md", "tags": []})).await);
    assert_eq!(cleared["tags"], json!([]));
    let after_clear = succeeded(&tool(&e, A.1, &full, "files_search", json!({"query": "tag:projet-a"})).await);
    assert!(after_clear["hits"].as_array().unwrap().is_empty());

    // 2. Validation and missing path errors.
    for bad in [
        json!({"path": "note.md", "tags": ["bad/tag"]}),
        json!({"path": "note.md", "tags": ["   "]}),
        json!({"path": "note.md", "tags": ["a".repeat(33)]}),
        json!({"path": "note.md", "tags": ["a ".repeat(1_000)]}),
        json!({"path": "note.md", "tags": vec!["dup"; 21]}),
        json!({"path": "note.md", "tags": vec!["dup"; 22]}),
        json!({"path": "", "tags": ["ok"]}),
    ] {
        let r = tool(&e, A.1, &full, "files_set_tags", bad).await;
        assert_eq!(r["error"]["code"], -32602, "{r}");
    }
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &full,
                "files_set_tags",
                json!({"path": "missing.txt", "tags": ["ok"]})
            )
            .await
        ),
        404
    );

    // 3. Set and clear favorite; search index updates immediately.
    let fav_on = succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_set_favorite",
            json!({"path": "note.md", "favorite": true}),
        )
        .await,
    );
    assert_eq!(fav_on["favorite"], true);
    let fav_hits = succeeded(&tool(&e, A.1, &full, "files_search", json!({"query": "is:fav"})).await);
    assert_eq!(fav_hits["hits"].as_array().unwrap().len(), 1);
    assert_eq!(fav_hits["hits"][0]["path"], "note.md");

    let fav_off = succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_set_favorite",
            json!({"path": "note.md", "favorite": false}),
        )
        .await,
    );
    assert_eq!(fav_off["favorite"], false);
    let fav_empty = succeeded(&tool(&e, A.1, &full, "files_search", json!({"query": "is:fav"})).await);
    assert!(fav_empty["hits"].as_array().unwrap().is_empty());
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &full,
                "files_set_favorite",
                json!({"path": "missing.txt", "favorite": true})
            )
            .await
        ),
        404
    );
    assert_eq!(
        tool(
            &e,
            A.1,
            &full,
            "files_set_favorite",
            json!({"path": "", "favorite": true})
        )
        .await["error"]["code"],
        -32602
    );

    // 4. Restricted tokens: read-only refused; scoped allowed inside scope, refused on root & outside.
    let t_alpha = e.state.registry.by_name("alpha").unwrap();
    let ro = format!(
        "Bearer {}",
        crate::auth::new_app_password_with_access(
            &e.state.db,
            &t_alpha,
            "alice",
            "ro-meta",
            &crate::auth::TokenAccess::new(true, Vec::new()),
        )
        .unwrap()
    );
    let scoped = format!(
        "Bearer {}",
        crate::auth::new_app_password_with_access(
            &e.state.db,
            &t_alpha,
            "alice",
            "sc-meta",
            &crate::auth::TokenAccess::new(false, vec![crate::fs::SafePath::new("mcp").unwrap()]),
        )
        .unwrap()
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &ro,
                "files_set_tags",
                json!({"path": "note.md", "tags": ["x"]})
            )
            .await
        ),
        403
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &ro,
                "files_set_favorite",
                json!({"path": "note.md", "favorite": true})
            )
            .await
        ),
        403
    );
    succeeded(
        &tool(
            &e,
            A.1,
            &scoped,
            "files_set_tags",
            json!({"path": "mcp/a.txt", "tags": ["ok"]}),
        )
        .await,
    );
    succeeded(
        &tool(
            &e,
            A.1,
            &scoped,
            "files_set_favorite",
            json!({"path": "mcp/a.txt", "favorite": true}),
        )
        .await,
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &scoped,
                "files_set_tags",
                json!({"path": "mcp", "tags": ["x"]})
            )
            .await
        ),
        403
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &scoped,
                "files_set_favorite",
                json!({"path": "mcp", "favorite": true})
            )
            .await
        ),
        403
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &scoped,
                "files_set_tags",
                json!({"path": "note.md", "tags": ["x"]})
            )
            .await
        ),
        403
    );

    // 5. Server read_only mode refuses metadata writes with 503 and mutates nothing.
    let ro_srv = env_with(Settings {
        mcp: vec![("alpha".into(), true)],
        read_only: true,
        ..Settings::default()
    });
    let ro_srv_auth = auth(&ro_srv, "alpha");
    let root = ro_srv
        .state
        .registry
        .by_name("alpha")
        .unwrap()
        .data_root()
        .open_subdir(&crate::fs::SafePath::new("alice").unwrap())
        .unwrap();
    root.atomic_write(&crate::fs::SafePath::new("x.txt").unwrap(), &mut &b"hi"[..])
        .unwrap();
    assert_eq!(
        error_status(
            &tool(
                &ro_srv,
                A.1,
                &ro_srv_auth,
                "files_set_tags",
                json!({"path": "x.txt", "tags": ["t"]})
            )
            .await
        ),
        503
    );
    assert_eq!(
        error_status(
            &tool(
                &ro_srv,
                A.1,
                &ro_srv_auth,
                "files_set_favorite",
                json!({"path": "x.txt", "favorite": true})
            )
            .await
        ),
        503
    );
    assert_eq!(
        root.labels(Some(&crate::fs::SafePath::new("x.txt").unwrap())).unwrap(),
        (vec![], false)
    );
}

#[tokio::test]
async fn trash_list_and_restore_tools() {
    let e = mcp_env();
    let full = auth(&e, "alpha");
    let beta = auth(&e, "beta");
    succeeded(&mkdir(&e, &full, "docs").await);
    let a = create(&e, &full, "docs/a.txt", "original-a").await;
    let b = create(&e, &full, "b.txt", "original-b").await;
    succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_delete",
            json!({"path": "docs/a.txt", "expectedEtag": a["etag"]}),
        )
        .await,
    );
    succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_delete",
            json!({"path": "b.txt", "expectedEtag": b["etag"]}),
        )
        .await,
    );

    // 1. Paginated trash_list returns both entries with metadata.
    let p0 = succeeded(&tool(&e, A.1, &full, "trash_list", json!({"page": 0, "limit": 1})).await);
    assert_eq!(p0["total"], 2);
    assert_eq!(p0["pages"], 2);
    assert_eq!(p0["hasMore"], true);
    assert_eq!(p0["entries"].as_array().unwrap().len(), 1);
    let p1 = succeeded(&tool(&e, A.1, &full, "trash_list", json!({"page": 1, "limit": 1})).await);
    assert_eq!(p1["hasMore"], false);
    assert_eq!(p1["entries"].as_array().unwrap().len(), 1);

    let all = succeeded(&tool(&e, A.1, &full, "trash_list", json!({})).await);
    assert_eq!(all["truncated"], false);
    let entries = all["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    let slot_a = entries.iter().find(|x| x["origin"] == "docs/a.txt").unwrap()["slot"]
        .as_str()
        .unwrap()
        .to_owned();
    let slot_b = entries.iter().find(|x| x["origin"] == "b.txt").unwrap()["slot"]
        .as_str()
        .unwrap()
        .to_owned();

    // 2. Cross-tenant isolation: beta sees empty trash and cannot restore alpha's slot.
    let beta_trash = succeeded(&tool(&e, B.1, &beta, "trash_list", json!({})).await);
    assert_eq!(beta_trash["total"], 0);
    assert_eq!(
        error_status(&tool(&e, B.1, &beta, "trash_restore", json!({"slot": slot_a})).await),
        404
    );

    // 3. Restricted tokens: scoped hides and refuses both; unscoped RO allows trash_list and refuses trash_restore.
    let t_alpha = e.state.registry.by_name("alpha").unwrap();
    let ro = format!(
        "Bearer {}",
        crate::auth::new_app_password_with_access(
            &e.state.db,
            &t_alpha,
            "alice",
            "ro-trash",
            &crate::auth::TokenAccess::new(true, Vec::new()),
        )
        .unwrap()
    );
    let scoped = format!(
        "Bearer {}",
        crate::auth::new_app_password_with_access(
            &e.state.db,
            &t_alpha,
            "alice",
            "sc-trash",
            &crate::auth::TokenAccess::new(false, vec![crate::fs::SafePath::new("docs").unwrap()]),
        )
        .unwrap()
    );
    let ro_list = succeeded(&tool(&e, A.1, &ro, "trash_list", json!({})).await);
    assert_eq!(ro_list["total"], 2);
    assert_eq!(
        error_status(&tool(&e, A.1, &ro, "trash_restore", json!({"slot": slot_a})).await),
        403
    );
    assert_eq!(
        error_status(&tool(&e, A.1, &scoped, "trash_list", json!({})).await),
        403
    );
    assert_eq!(
        error_status(&tool(&e, A.1, &scoped, "trash_restore", json!({"slot": slot_a})).await),
        403
    );

    // 4. Restore with name collision appends "(restored)" without overwriting; restores clean item to original path.
    create(&e, &full, "docs/a.txt", "replacement").await;
    let ra = succeeded(&tool(&e, A.1, &full, "trash_restore", json!({"slot": slot_a})).await);
    assert_eq!(ra["slot"], slot_a);
    assert_eq!(ra["restoredPath"], "docs/a (restored).txt");
    assert_eq!(
        succeeded(&tool(&e, A.1, &full, "files_get", json!({"path": "docs/a.txt"})).await)["content"],
        "replacement"
    );
    assert_eq!(
        succeeded(&tool(&e, A.1, &full, "files_get", json!({"path": "docs/a (restored).txt"})).await)["content"],
        "original-a"
    );
    let rb = succeeded(&tool(&e, A.1, &full, "trash_restore", json!({"slot": slot_b})).await);
    assert_eq!(rb["restoredPath"], "b.txt");
    let found_b = succeeded(&tool(&e, A.1, &full, "files_search", json!({"query": "b.txt"})).await);
    assert_eq!(found_b["hits"].as_array().unwrap().len(), 1);
    assert_eq!(
        succeeded(&tool(&e, A.1, &full, "trash_list", json!({})).await)["total"],
        0
    );

    // 5. Validation and unknown slot.
    for bad in [
        "",
        "not-a-slot",
        &"A".repeat(32),
        &"0".repeat(31),
        "../00000000000000000000000000000000",
    ] {
        assert_eq!(
            tool(&e, A.1, &full, "trash_restore", json!({"slot": bad})).await["error"]["code"],
            -32602,
            "{bad}"
        );
    }
    assert_eq!(
        error_status(&tool(&e, A.1, &full, "trash_restore", json!({"slot": "0".repeat(32)})).await),
        404
    );
    assert_eq!(
        tool(&e, A.1, &full, "trash_list", json!({"limit": 0})).await["error"]["code"],
        -32602
    );
    assert_eq!(
        tool(&e, A.1, &full, "trash_list", json!({"limit": 201})).await["error"]["code"],
        -32602
    );
    assert_eq!(
        tool(&e, A.1, &full, "trash_list", json!({"page": 10_001})).await["error"]["code"],
        -32602
    );
    succeeded(&tool(&e, A.1, &full, "trash_list", json!({"page": 10_000})).await);

    // 6. Server read_only mode allows trash_list (200) and refuses trash_restore (503).
    let ro_srv = env_with(Settings {
        mcp: vec![("alpha".into(), true)],
        read_only: true,
        ..Settings::default()
    });
    let ro_srv_auth = auth(&ro_srv, "alpha");
    let root = ro_srv
        .state
        .registry
        .by_name("alpha")
        .unwrap()
        .data_root()
        .open_subdir(&crate::fs::SafePath::new("alice").unwrap())
        .unwrap();
    let p = crate::fs::SafePath::new("gone.txt").unwrap();
    root.atomic_write(&p, &mut &b"bye"[..]).unwrap();
    root.trash(&p, "alice").unwrap();
    let listed = succeeded(&tool(&ro_srv, A.1, &ro_srv_auth, "trash_list", json!({})).await);
    assert_eq!(listed["total"], 1);
    let slot = listed["entries"][0]["slot"].as_str().unwrap();
    assert_eq!(
        error_status(&tool(&ro_srv, A.1, &ro_srv_auth, "trash_restore", json!({"slot": slot})).await),
        503
    );
    assert_eq!(root.trash_list().unwrap().len(), 1);
}

#[tokio::test]
async fn files_grep_content_bounds_and_scopes() {
    let e = mcp_env();
    let full = auth(&e, "alpha");
    succeeded(&mkdir(&e, &full, "llm").await);
    succeeded(&mkdir(&e, &full, "reboot").await);
    succeeded(&mkdir(&e, &full, "reboot/grub").await);

    create(
        &e,
        &full,
        "llm/guide.md",
        "First line\nNeedle in Markdown\nÉté 2026\nİstanbul test\n",
    )
    .await;
    create(&e, &full, "reboot/grub/grub.cfg", "set timeout=5\n# NEEDLE in grub\n").await;
    create(&e, &full, "reboot/secret.txt", "NEEDLE in parent secret\n").await;
    create(&e, &full, "outside.md", "NEEDLE outside scopes\n").await;
    create(&e, &full, "Makefile", "all:\n\techo needle in extensionless\n").await;

    // Long single line (no newline) to verify bounded excerpts.
    let long_line = format!("{}needle-here{}", "a".repeat(2000), "b".repeat(2000));
    create(&e, &full, "llm/minified.txt", &long_line).await;

    // Binary .png, binary extensionless, and NUL-byte masquerading as .txt: all skipped cleanly.
    let bin_b64 = base64ct::Base64::encode_string(b"\x89PNG\r\n\x1a\nneedle\x00binary");
    succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_put",
            json!({"path": "llm/pic.png", "content": bin_b64, "encoding": "base64"}),
        )
        .await,
    );
    let nul_txt = base64ct::Base64::encode_string(b"fake text\x00with needle inside");
    succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_put",
            json!({"path": "llm/fake.txt", "content": nul_txt, "encoding": "base64"}),
        )
        .await,
    );
    succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_put",
            json!({"path": "llm/blob", "content": nul_txt, "encoding": "base64"}),
        )
        .await,
    );

    // Oversized text file (> 1 MiB).
    let huge = "needle\n".repeat(160_000); // > 1 MiB
    create(&e, &full, "llm/huge.log", &huge).await;

    // 1. Default case-insensitive literal search across account finds text/md/cfg/Makefile, skips binaries & huge.
    let all = succeeded(&tool(&e, A.1, &full, "files_grep", json!({"query": "needle"})).await);
    let paths: Vec<&str> = all["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["path"].as_str().unwrap())
        .collect();
    assert!(paths.contains(&"llm/guide.md"), "{paths:?}");
    assert!(paths.contains(&"reboot/grub/grub.cfg"), "{paths:?}");
    assert!(paths.contains(&"Makefile"), "{paths:?}");
    assert!(paths.contains(&"llm/minified.txt"), "{paths:?}");
    assert!(!paths.contains(&"llm/pic.png"), "{paths:?}");
    assert!(!paths.contains(&"llm/fake.txt"), "{paths:?}");
    assert!(!paths.contains(&"llm/blob"), "{paths:?}");
    assert!(!paths.contains(&"llm/huge.log"), "{paths:?}");
    assert!(all["skippedBinary"].as_u64().unwrap() >= 2, "{all}");
    assert_eq!(all["skippedLarge"], 1, "{all}");
    assert_eq!(all["truncated"], true, "{all}");

    // Excerpt on the 4000-char minified line is bounded (<= 200 chars including ellipses) and contains the needle.
    let mini = all["matches"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["path"] == "llm/minified.txt")
        .unwrap();
    let excerpt = mini["excerpt"].as_str().unwrap();
    assert!(excerpt.contains("needle-here"), "{excerpt}");
    assert!(
        excerpt.chars().count() <= 200,
        "excerpt too long: {}",
        excerpt.chars().count()
    );

    // 2. Case-sensitive & Unicode case-folding.
    let cs = succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_grep",
            json!({"query": "NEEDLE", "caseSensitive": true}),
        )
        .await,
    );
    let cs_paths: Vec<&str> = cs["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["path"].as_str().unwrap())
        .collect();
    assert!(cs_paths.contains(&"reboot/grub/grub.cfg"));
    assert!(!cs_paths.contains(&"llm/guide.md"));

    let uni = succeeded(&tool(&e, A.1, &full, "files_grep", json!({"query": "été"})).await);
    assert_eq!(uni["matches"].as_array().unwrap().len(), 1);
    assert_eq!(uni["matches"][0]["line"], 3);
    let ist = succeeded(&tool(&e, A.1, &full, "files_grep", json!({"query": "i\u{307}stanbul"})).await);
    assert_eq!(ist["matches"].as_array().unwrap().len(), 1);
    assert_eq!(ist["matches"][0]["line"], 4);

    // 3. Glob filter and direct single-file path (including oversized file directly targeted).
    let only_cfg = succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_grep",
            json!({"query": "needle", "glob": "*.cfg"}),
        )
        .await,
    );
    assert_eq!(only_cfg["matches"].as_array().unwrap().len(), 1);
    assert_eq!(only_cfg["matches"][0]["path"], "reboot/grub/grub.cfg");

    let single = succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_grep",
            json!({"query": "timeout=5", "path": "reboot/grub/grub.cfg"}),
        )
        .await,
    );
    assert_eq!(single["matches"].as_array().unwrap().len(), 1);
    assert_eq!(single["matches"][0]["line"], 1);

    let single_huge = succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_grep",
            json!({"query": "needle", "path": "llm/huge.log"}),
        )
        .await,
    );
    assert!(single_huge["matches"].as_array().unwrap().is_empty());
    assert_eq!(single_huge["skippedLarge"], 1);
    assert_eq!(single_huge["truncated"], true);

    // Direct single-file binary & glob mismatch branches.
    let single_png = succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_grep",
            json!({"query": "needle", "path": "llm/pic.png"}),
        )
        .await,
    );
    assert_eq!(single_png["skippedBinary"], 1);
    assert_eq!(single_png["scannedFiles"], 0);
    let single_miss = succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_grep",
            json!({"query": "timeout", "path": "reboot/grub/grub.cfg", "glob": "*.md"}),
        )
        .await,
    );
    assert_eq!(single_miss["scannedFiles"], 0);
    assert_eq!(single_miss["skippedBinary"], 0);

    // 4. maxMatches and maxMatchesPerFile bounds.
    create(&e, &full, "llm/many.txt", "hit 1\nhit 2\nhit 3\nhit 4\n").await;
    let per_file = succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_grep",
            json!({"query": "hit", "path": "llm/many.txt", "maxMatchesPerFile": 2}),
        )
        .await,
    );
    assert_eq!(per_file["matches"].as_array().unwrap().len(), 2);
    assert_eq!(per_file["truncated"], true);
    let capped = succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_grep",
            json!({"query": "needle", "maxMatches": 2}),
        )
        .await,
    );
    assert_eq!(capped["matches"].as_array().unwrap().len(), 2);
    assert_eq!(capped["truncated"], true);

    // 5. Multi-scope and read-only keys: strictly confined, parent & outside refused with 403.
    let t_alpha = e.state.registry.by_name("alpha").unwrap();
    let sp = |s: &str| crate::fs::SafePath::new(s).unwrap();
    let multi_ro = format!(
        "Bearer {}",
        crate::auth::new_app_password_with_access(
            &e.state.db,
            &t_alpha,
            "alice",
            "multi-grep",
            &crate::auth::TokenAccess::new(true, vec![sp("llm"), sp("reboot/grub")]),
        )
        .unwrap()
    );
    let scoped = succeeded(&tool(&e, A.1, &multi_ro, "files_grep", json!({"query": "needle"})).await);
    assert_eq!(scoped["scope"], "llm, reboot/grub");
    let spaths: Vec<&str> = scoped["matches"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["path"].as_str().unwrap())
        .collect();
    assert!(spaths.contains(&"llm/guide.md") && spaths.contains(&"reboot/grub/grub.cfg"));
    assert!(!spaths.contains(&"reboot/secret.txt") && !spaths.contains(&"outside.md") && !spaths.contains(&"Makefile"));
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &multi_ro,
                "files_grep",
                json!({"query": "needle", "path": "reboot"})
            )
            .await
        ),
        403
    );
    assert_eq!(
        error_status(
            &tool(
                &e,
                A.1,
                &multi_ro,
                "files_grep",
                json!({"query": "needle", "path": "outside.md"})
            )
            .await
        ),
        403
    );

    // Exact 200-char query is accepted; 201 is rejected.
    succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_grep",
            json!({"query": "a".repeat(200), "path": "llm"}),
        )
        .await,
    );
    // Plain-text content in a non-text extension (.pdf) is never matched (filtered by is_candidate).
    create(&e, &full, "llm/fake.pdf", "plain ascii needle inside pdf extension\n").await;
    let pdf_scan = succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_grep",
            json!({"query": "pdf extension", "path": "llm"}),
        )
        .await,
    );
    assert!(pdf_scan["matches"].as_array().unwrap().is_empty());

    // 501 small files + 1 oversized file in a folder: max_hits=500 scans all 500 small files (more -> truncated),
    // and max_size excludes the oversized file so it never evicts one of the 500 small files.
    let root = e
        .state
        .registry
        .by_name("alpha")
        .unwrap()
        .data_root()
        .open_subdir(&sp("alice"))
        .unwrap();
    root.mkdir(&sp("bulk501")).unwrap();
    for i in 0..501 {
        root.atomic_write(&sp(&format!("bulk501/f{i:03}.txt")), &mut &b"hello"[..])
            .unwrap();
    }
    root.renew_etags(None).unwrap();
    let g501 = succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_grep",
            json!({"query": "nope", "path": "bulk501"}),
        )
        .await,
    );
    assert_eq!(g501["scannedFiles"], 500, "{g501}");
    assert_eq!(g501["skippedLarge"], 0, "{g501}");
    assert_eq!(g501["truncated"], true, "{g501}");

    // Add a newer oversized file in bulk501: max_size filters it before the 500-file cap so scannedFiles stays 500.
    let big_newer = vec![b'x'; 1_048_577];
    root.atomic_write(&sp("bulk501/zzz_huge.log"), &mut big_newer.as_slice())
        .unwrap();
    root.renew_etags(None).unwrap();
    let g501_big = succeeded(
        &tool(
            &e,
            A.1,
            &full,
            "files_grep",
            json!({"query": "nope", "path": "bulk501"}),
        )
        .await,
    );
    assert_eq!(g501_big["scannedFiles"], 500, "{g501_big}");
    assert_eq!(g501_big["skippedLarge"], 1, "{g501_big}");
    assert_eq!(g501_big["truncated"], true, "{g501_big}");

    // 6. Validation errors and missing path.
    for bad in [
        json!({"query": ""}),
        json!({"query": "a".repeat(201)}),
        json!({"query": "x", "glob": "dir/a.md"}),
        json!({"query": "x", "maxMatches": 0}),
        json!({"query": "x", "maxMatches": 201}),
        json!({"query": "x", "maxMatchesPerFile": 0}),
        json!({"query": "x", "maxMatchesPerFile": 21}),
        json!({"query": "x", "path": "../etc"}),
    ] {
        assert_eq!(tool(&e, A.1, &full, "files_grep", bad).await["error"]["code"], -32602);
    }
    assert_eq!(
        error_status(&tool(&e, A.1, &full, "files_grep", json!({"query": "x", "path": "nope"})).await),
        404
    );

    // 7. Concurrency cap: exhausting mcp_grep returns 503.
    let _held = e
        .state
        .mcp_grep
        .acquire_many(e.state.mcp_grep.available_permits() as u32)
        .await
        .unwrap();
    assert_eq!(
        error_status(&tool(&e, A.1, &full, "files_grep", json!({"query": "needle"})).await),
        503
    );
}

#[tokio::test]
async fn tools_list_matches_mcp_schema_contract() {
    let e = mcp_env();
    let full = auth(&e, "alpha");
    let (status, resp) = rpc(
        &e,
        A.1,
        &full,
        json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let tools = resp["result"]["tools"].as_array().unwrap();
    assert!(!tools.is_empty());
    let mut seen = std::collections::HashSet::new();
    for t in tools {
        let name = t["name"].as_str().unwrap();
        assert!(!name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'));
        assert!(seen.insert(name.to_owned()), "duplicate tool name: {name}");
        assert!(!t["description"].as_str().unwrap_or("").is_empty(), "{name}");
        let schema = t["inputSchema"].as_object().unwrap();
        assert_eq!(schema.get("type").and_then(Value::as_str), Some("object"), "{name}");
        assert_eq!(
            schema.get("additionalProperties").and_then(Value::as_bool),
            Some(false),
            "{name} must reject unknown arguments in schema"
        );
        let props = schema.get("properties").and_then(Value::as_object).unwrap();
        if let Some(req) = schema.get("required") {
            for r in req.as_array().unwrap() {
                let key = r.as_str().unwrap();
                assert!(
                    props.contains_key(key),
                    "{name}: required field {key} missing from properties"
                );
            }
        }
        if let Some(ann) = t.get("annotations") {
            let obj = ann.as_object().unwrap();
            for (k, v) in obj {
                assert!(v.is_boolean(), "{name}: annotation {k} must be boolean");
            }
        }
    }
}

#[test]
fn arbitrary_parser_input_never_panics() {
    use proptest::prelude::*;
    proptest!(|(data in prop::collection::vec(any::<u8>(), 0..2048))| {
        fuzz_parse_only(&data);
    });
}

#[cfg(all(test, feature = "fuzzing"))]
mod fuzz_seeds {
    use super::*;

    #[test]
    fn mcp_seeds_replay() {
        let mut count = 0usize;
        for entry in std::fs::read_dir("fuzz/corpus/mcp").unwrap() {
            fuzz_mcp(&std::fs::read(entry.unwrap().path()).unwrap());
            count += 1;
        }
        assert!(count >= 4);
    }
}

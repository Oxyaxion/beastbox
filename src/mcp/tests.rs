use super::tools::MAX_CONTENT;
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
    assert_eq!(tools.len(), 9);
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
        json!({"path": "unicode.txt", "length": MAX_CONTENT + 1}),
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
    let too_big = put(&e, &authorization, "big.txt", &"x".repeat(MAX_CONTENT + 1)).await;
    assert_eq!(too_big["error"]["code"], -32602);
    assert!(!e.a_root.path().join("alice/big.txt").exists());
    let exact = put(&e, &authorization, "exact.txt", &"x".repeat(MAX_CONTENT)).await;
    assert_eq!(succeeded(&exact)["size"], MAX_CONTENT);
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
    assert_eq!(without_params["result"]["tools"].as_array().unwrap().len(), 9);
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
    let oversized_bytes = vec![b'x'; MAX_CONTENT + 1];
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

    // Default files_get length is 64 KiB (not 64 + 1024), and exact 512 KiB base64 write succeeds.
    let big65k = vec![b'z'; 64 * 1024 + 1];
    std::fs::write(e.a_root.path().join("alice/big65k.txt"), &big65k).unwrap();
    let g = succeeded(&tool(&e, A.1, &authorization, "files_get", json!({"path": "big65k.txt"})).await);
    assert_eq!(g["length"], 64 * 1024);
    assert_eq!(g["truncated"], true);
    let exact_b64 = base64ct::Base64::encode_string(&vec![b'b'; MAX_CONTENT]);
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
    assert_eq!(put_b64["size"], MAX_CONTENT);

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

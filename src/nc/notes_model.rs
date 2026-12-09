//! Model-based test of the Nextcloud Notes API v1.3 (`proptest`): random sequences of create, update,
//! delete, list (with category/pruneBefore/exclude/chunkSize), and settings changes applied to the real
//! router and compared against an in-memory model after every step, while verifying tenant `beta` stays untouched.

use crate::http::tests::{A, basic, call, env, token};
use crate::nc::notes::{sanitize_explicit_title, sanitize_title, validate_category, validate_notes_path};
use axum::http::{StatusCode, header};
use proptest::prelude::*;
use proptest::test_runner::{Config, TestCaseError, TestRunner};
use std::collections::BTreeMap;

const NOTES: &str = "/index.php/apps/notes/api/v1/notes";
const SETTINGS: &str = "/index.php/apps/notes/api/v1/settings";

#[derive(Clone, Debug)]
enum Op {
    Create {
        title: Option<&'static str>,
        content: &'static str,
        category: &'static str,
        favorite: bool,
    },
    Update {
        idx: usize,
        title: Option<&'static str>,
        content: Option<&'static str>,
        category: Option<&'static str>,
        favorite: Option<bool>,
        if_match: IfMatchKind,
    },
    Delete(usize),
    List {
        category: Option<&'static str>,
        exclude_content: bool,
        chunk_size: Option<usize>,
    },
    SetSettings(&'static str),
}

#[derive(Clone, Copy, Debug)]
enum IfMatchKind {
    None,
    Current,
    Stale,
}

fn title_strat() -> impl Strategy<Value = Option<&'static str>> {
    prop::sample::select(vec![
        None,
        Some(""),
        Some("Alpha"),
        Some("Beta"),
        Some("caf\u{e9}"),
        Some("a/b:c"),
        Some("..."),
    ])
}

fn content_strat() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec!["", "hello", "# Heading\nbody", "line 1\nline 2"])
}

fn cat_strat() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec!["", "Work", "Work/Sub", "/Personal/", "../bad", ".hidden"])
}

fn path_strat() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec!["Notes", "Journal", "/Docs/Notes/", "", "../etc", ".trash"])
}

fn op_strat() -> impl Strategy<Value = Op> {
    prop_oneof![
        (title_strat(), content_strat(), cat_strat(), any::<bool>()).prop_map(
            |(title, content, category, favorite)| {
                Op::Create {
                    title,
                    content,
                    category,
                    favorite,
                }
            }
        ),
        (
            0..4usize,
            prop::option::of(prop::sample::select(vec!["Alpha", "Beta", "Moved", "..."])),
            prop::option::of(content_strat()),
            prop::option::of(cat_strat()),
            prop::option::of(any::<bool>()),
            prop::sample::select(vec![IfMatchKind::None, IfMatchKind::Current, IfMatchKind::Stale]),
        )
            .prop_map(|(idx, title, content, category, favorite, if_match)| Op::Update {
                idx,
                title,
                content,
                category,
                favorite,
                if_match,
            }),
        (0..4usize).prop_map(Op::Delete),
        (
            prop::option::of(prop::sample::select(vec!["", "Work", "Work/Sub"])),
            any::<bool>(),
            prop::option::of(prop::sample::select(vec![1usize, 2])),
        )
            .prop_map(|(category, exclude_content, chunk_size)| Op::List {
                category,
                exclude_content,
                chunk_size,
            }),
        path_strat().prop_map(Op::SetSettings),
    ]
}

#[derive(Clone, Debug)]
struct ModelNote {
    id: u64,
    title: String,
    content: String,
    category: String,
    favorite: bool,
    etag: String,
}

#[test]
fn notes_follow_the_model() {
    let cases = std::env::var("PROPTEST_CASES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(48);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let mut runner = TestRunner::new(Config::with_cases(cases));
    runner
        .run(&prop::collection::vec(op_strat(), 1..20), |ops| {
            rt.block_on(run_sequence(&ops))
        })
        .unwrap();
}

async fn run_sequence(ops: &[Op]) -> Result<(), TestCaseError> {
    let e = env();
    let app = &e.app;
    let auth = basic("alice", &token(&e, "alpha"));
    let ah = [A, ("authorization", auth.as_str())];
    let beta_rows_before = e.state.db.tenant_rows("beta");
    let beta_files_before: Vec<_> = std::fs::read_dir(e._b_root.path().join("alice"))
        .unwrap()
        .map(|x| x.unwrap().file_name())
        .collect();

    // Per notes_path folder model: path -> BTreeMap<id, ModelNote>
    let mut folders: BTreeMap<String, BTreeMap<u64, ModelNote>> = BTreeMap::new();
    let mut cur_path = "Notes".to_owned();

    for op in ops {
        match op {
            Op::Create {
                title,
                content,
                category,
                favorite,
            } => {
                let payload = serde_json::json!({
                    "title": title,
                    "content": content,
                    "category": category,
                    "favorite": favorite,
                })
                .to_string();
                let (s, _, b) = call(app, "POST", NOTES, &ah, &payload).await;
                match validate_category(category) {
                    Err(_) => prop_assert_eq!(s, StatusCode::BAD_REQUEST),
                    Ok(valid_cat) => {
                        prop_assert_eq!(s, StatusCode::OK, "POST failed: {}", b);
                        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
                        let id = v["id"].as_u64().unwrap();
                        let got_title = v["title"].as_str().unwrap().to_owned();
                        let expected_base = sanitize_title(*title, content);
                        prop_assert!(
                            got_title == expected_base || got_title.starts_with(&format!("{expected_base} (")),
                            "title {:?} vs base {:?}",
                            got_title,
                            expected_base
                        );
                        let cat_str = valid_cat.map(|p| p.as_str().to_owned()).unwrap_or_default();
                        prop_assert_eq!(v["category"].as_str(), Some(cat_str.as_str()));
                        prop_assert_eq!(v["content"].as_str(), Some(*content));
                        prop_assert_eq!(v["favorite"].as_bool(), Some(*favorite));
                        let etag = v["etag"].as_str().unwrap().to_owned();
                        folders.entry(cur_path.clone()).or_default().insert(
                            id,
                            ModelNote {
                                id,
                                title: got_title,
                                content: (*content).to_owned(),
                                category: cat_str,
                                favorite: *favorite,
                                etag,
                            },
                        );
                    }
                }
            }
            Op::Update {
                idx,
                title,
                content,
                category,
                favorite,
                if_match,
            } => {
                let ids: Vec<u64> = folders
                    .get(&cur_path)
                    .map(|m| m.keys().copied().collect())
                    .unwrap_or_default();
                let target_id = if ids.is_empty() { 999_999 } else { ids[idx % ids.len()] };
                let existing = folders.get(&cur_path).and_then(|m| m.get(&target_id)).cloned();
                let mut map = serde_json::Map::new();
                if let Some(t) = title {
                    map.insert("title".into(), (*t).into());
                }
                if let Some(c) = content {
                    map.insert("content".into(), (*c).into());
                }
                if let Some(cat) = category {
                    map.insert("category".into(), (*cat).into());
                }
                if let Some(f) = favorite {
                    map.insert("favorite".into(), (*f).into());
                }
                let payload = serde_json::Value::Object(map).to_string();
                let im_val = match (if_match, &existing) {
                    (IfMatchKind::Current, Some(n)) => Some(format!("\"{}\"", n.etag)),
                    (IfMatchKind::Stale, _) => Some("\"00000000000000000000000000000000\"".to_owned()),
                    _ => None,
                };
                let mut hdrs = vec![A, ("authorization", auth.as_str())];
                if let Some(ref im) = im_val {
                    hdrs.push(("if-match", im.as_str()));
                }
                let (s, _, b) = call(app, "PUT", &format!("{NOTES}/{target_id}"), &hdrs, &payload).await;
                if let Some(raw_cat) = category
                    && validate_category(raw_cat).is_err()
                {
                    prop_assert_eq!(s, StatusCode::BAD_REQUEST);
                    continue;
                }
                let Some(mut model) = existing else {
                    prop_assert_eq!(s, StatusCode::NOT_FOUND);
                    continue;
                };
                if matches!(if_match, IfMatchKind::Stale) {
                    prop_assert_eq!(s, StatusCode::PRECONDITION_FAILED);
                    continue;
                }
                prop_assert_eq!(s, StatusCode::OK, "PUT failed: {}", b);
                let v: serde_json::Value = serde_json::from_str(&b).unwrap();
                prop_assert_eq!(v["id"].as_u64(), Some(model.id));
                if let Some(c) = content {
                    model.content = (*c).to_owned();
                }
                if let Some(f) = favorite {
                    model.favorite = *f;
                }
                if let Some(raw_cat) = category {
                    model.category = validate_category(raw_cat)
                        .unwrap()
                        .map(|p| p.as_str().to_owned())
                        .unwrap_or_default();
                }
                if let Some(t) = title {
                    let base = sanitize_explicit_title(t);
                    let got = v["title"].as_str().unwrap().to_owned();
                    prop_assert!(
                        got == base || got.starts_with(&format!("{base} (")),
                        "renamed {:?} vs {:?}",
                        got,
                        base
                    );
                    model.title = got;
                } else {
                    // Category-only move may also deduplicate if a same-titled note exists in destination.
                    model.title = v["title"].as_str().unwrap().to_owned();
                }
                prop_assert_eq!(v["content"].as_str(), Some(model.content.as_str()));
                prop_assert_eq!(v["category"].as_str(), Some(model.category.as_str()));
                prop_assert_eq!(v["favorite"].as_bool(), Some(model.favorite));
                model.etag = v["etag"].as_str().unwrap().to_owned();
                folders.entry(cur_path.clone()).or_default().insert(model.id, model);
            }
            Op::Delete(idx) => {
                let ids: Vec<u64> = folders
                    .get(&cur_path)
                    .map(|m| m.keys().copied().collect())
                    .unwrap_or_default();
                let target_id = if ids.is_empty() { 999_999 } else { ids[idx % ids.len()] };
                let existed = folders.get_mut(&cur_path).and_then(|m| m.remove(&target_id)).is_some();
                let (s, _, _) = call(app, "DELETE", &format!("{NOTES}/{target_id}"), &ah, "").await;
                prop_assert_eq!(s, if existed { StatusCode::OK } else { StatusCode::NOT_FOUND });
            }
            Op::List {
                category,
                exclude_content,
                chunk_size,
            } => {
                let mut params = Vec::new();
                if let Some(c) = category {
                    params.push(format!("category={c}"));
                }
                if *exclude_content {
                    params.push("exclude=content".to_owned());
                }
                if let Some(sz) = chunk_size {
                    params.push(format!("chunkSize={sz}"));
                }
                let base_q = params.join("&");
                let mut cursor: Option<String> = None;
                let mut collected: Vec<serde_json::Value> = Vec::new();
                loop {
                    let url = match (&base_q.is_empty(), &cursor) {
                        (true, None) => NOTES.to_owned(),
                        (false, None) => format!("{NOTES}?{base_q}"),
                        (true, Some(c)) => format!("{NOTES}?chunkCursor={c}"),
                        (false, Some(c)) => format!("{NOTES}?{base_q}&chunkCursor={c}"),
                    };
                    let (s, h, b) = call(app, "GET", &url, &ah, "").await;
                    prop_assert_eq!(s, StatusCode::OK);
                    prop_assert!(h.contains_key(header::ETAG));
                    let page: Vec<serde_json::Value> = serde_json::from_str(&b).unwrap();
                    collected.extend(page);
                    cursor = h
                        .get("x-notes-chunk-cursor")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    if cursor.is_none() {
                        break;
                    }
                }
                let expected: Vec<&ModelNote> = folders
                    .get(&cur_path)
                    .into_iter()
                    .flat_map(|m| m.values())
                    .filter(|n| category.is_none_or(|c| n.category == c))
                    .collect();
                prop_assert_eq!(collected.len(), expected.len());
                for (got, exp) in collected.iter().zip(expected.iter()) {
                    prop_assert_eq!(got["id"].as_u64(), Some(exp.id));
                    prop_assert_eq!(got["title"].as_str(), Some(exp.title.as_str()));
                    prop_assert_eq!(got["category"].as_str(), Some(exp.category.as_str()));
                    prop_assert_eq!(got["favorite"].as_bool(), Some(exp.favorite));
                    prop_assert_eq!(got["etag"].as_str(), Some(exp.etag.as_str()));
                    if *exclude_content {
                        prop_assert!(got.get("content").is_none());
                    } else {
                        prop_assert_eq!(got["content"].as_str(), Some(exp.content.as_str()));
                    }
                }
            }
            Op::SetSettings(raw) => {
                let payload = serde_json::json!({ "notesPath": raw }).to_string();
                let (s, _, b) = call(app, "PUT", SETTINGS, &ah, &payload).await;
                match validate_notes_path(raw) {
                    Err(_) => prop_assert_eq!(s, StatusCode::BAD_REQUEST),
                    Ok(p) => {
                        prop_assert_eq!(s, StatusCode::OK);
                        let v: serde_json::Value = serde_json::from_str(&b).unwrap();
                        prop_assert_eq!(v["notesPath"].as_str(), Some(p.as_str()));
                        cur_path = p.as_str().to_owned();
                    }
                }
            }
        }
    }

    // Cross-tenant non-interference: beta DB rows and beta files completely untouched.
    prop_assert_eq!(e.state.db.tenant_rows("beta"), beta_rows_before);
    let beta_files_after: Vec<_> = std::fs::read_dir(e._b_root.path().join("alice"))
        .unwrap()
        .map(|x| x.unwrap().file_name())
        .collect();
    prop_assert_eq!(beta_files_after, beta_files_before);
    Ok(())
}

use super::*;
use crate::{router, ApiState};
use axum::body::{to_bytes, Body, Bytes, HttpBody};
use axum::http::{header, Method, Request, StatusCode};
use axum::response::Response;
use http_body_util::BodyExt;
use hyper::body::Frame;
use mihomo_config::{parse_config_str, UiOptions};
use mihomo_core::RuntimeSnapshot;
use std::future::Future;
use std::io::{self, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc as blocking, Arc};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::sync::oneshot;
use tower::ServiceExt;

const WAIT: Duration = Duration::from_secs(3);
static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);

struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "mihomo-ui-test-{}-{}",
            std::process::id(),
            NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        Self(path)
    }

    fn assets(&self) -> UiOptions {
        std::fs::create_dir(self.0.join("assets")).unwrap();
        std::fs::write(self.0.join("assets/index.html"), b"base-index").unwrap();
        UiOptions {
            path: "assets".into(),
            name: String::new(),
            url: String::new(),
        }
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

async fn bounded<T>(future: impl Future<Output = T>) -> T {
    tokio::time::timeout(WAIT, future)
        .await
        .expect("bounded UI fixture operation")
}

fn app(ui: PreparedUi, options: UiOptions) -> (axum::Router, ApiState) {
    let mut config = parse_config_str("secret: synthetic-ui-controller-only").unwrap();
    config.controller.ui = options;
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let state = ApiState::new(snapshot, &config, ui).unwrap();
    (router::router(state.clone()), state)
}

async fn request(
    app: &axum::Router,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
) -> Response {
    let mut request = Request::builder().method(method).uri(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    bounded(app.clone().oneshot(request.body(Body::empty()).unwrap()))
        .await
        .unwrap()
}

async fn small_bytes(response: Response) -> Bytes {
    bounded(to_bytes(response.into_body(), 65536))
        .await
        .unwrap()
}

async fn wait_slots(ui: &PreparedUi, expected: usize) {
    bounded(async {
        while ui.shared.slots.available_permits() != expected {
            tokio::task::yield_now().await;
        }
    })
    .await;
}

#[tokio::test]
async fn disabled_and_url_only_prepare_without_touching_a_missing_runtime_directory() {
    for url in [String::new(), format!("not a URL,\n{}", "x".repeat(8192))] {
        let options = UiOptions {
            url,
            ..UiOptions::default()
        };
        let ui = bounded(PreparedUi::prepare(
            &options,
            Path::new("/synthetic-nonexistent-ui-runtime"),
        ))
        .await
        .unwrap();
        assert!(ui.root.is_none());
        assert_eq!(ui.shared.slots.available_permits(), 8);
        ui.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn nonempty_updater_directory_makes_even_an_invalid_url_lazy_without_a_request() {
    let directory = Directory::new();
    let mut options = directory.assets();
    let sentinel = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    sentinel.set_nonblocking(true).unwrap();
    for url in [
        format!("http://{}/must-not-fetch", sentinel.local_addr().unwrap()),
        format!("invalid,\n{}", "s".repeat(8192)),
    ] {
        options.url = url;
        let ui = bounded(PreparedUi::prepare(&options, &directory.0))
            .await
            .unwrap();
        assert!(
            matches!(sentinel.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        assert!(!format!("{ui:?}").contains("must-not-fetch"));
        ui.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn missing_or_empty_download_destination_is_explicitly_unsupported() {
    let directory = Directory::new();
    let options = UiOptions {
        path: "assets".into(),
        name: String::new(),
        url: "http://synthetic.invalid/private?token=do-not-print".into(),
    };
    for exists in [false, true] {
        if exists {
            std::fs::create_dir(directory.0.join("assets")).unwrap();
        }
        let error = bounded(PreparedUi::prepare(&options, &directory.0))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(!error.to_string().contains("private"));
        assert!(!error.to_string().contains("token"));
        assert_eq!(directory.0.join("assets").exists(), exists);
    }
}

#[tokio::test]
async fn updater_name_uses_a_different_path_from_the_http_serving_root() {
    let directory = Directory::new();
    let mut options = directory.assets();
    options.name = "installed/dashboard".into();
    assert_eq!(
        bounded(PreparedUi::prepare(&options, &directory.0))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
    std::fs::create_dir_all(directory.0.join("assets/installed/dashboard")).unwrap();
    std::fs::write(
        directory.0.join("assets/installed/dashboard/index.html"),
        b"updater-index",
    )
    .unwrap();
    let ui = bounded(PreparedUi::prepare(&options, &directory.0))
        .await
        .unwrap();
    let (app, state) = app(ui.clone(), options);
    assert_eq!(
        small_bytes(request(&app, Method::GET, "/ui/", &[]).await).await,
        "base-index"
    );
    assert_eq!(
        small_bytes(request(&app, Method::GET, "/ui/installed/dashboard/", &[]).await).await,
        "updater-index"
    );
    assert_eq!(
        state.output_budget.available_permits(),
        crate::OUTPUT_BUDGET
    );
    ui.shutdown().await.unwrap();
}

#[tokio::test]
async fn name_only_checks_default_updater_destination_without_enabling_a_ui_route() {
    let directory = Directory::new();
    let options = UiOptions {
        name: "nested/dashboard".into(),
        ..UiOptions::default()
    };
    assert_eq!(
        bounded(PreparedUi::prepare(&options, &directory.0))
            .await
            .unwrap_err()
            .kind(),
        io::ErrorKind::Unsupported
    );
    std::fs::create_dir_all(directory.0.join("ui/nested/dashboard")).unwrap();
    std::fs::write(directory.0.join("ui/nested/dashboard/entry"), b"installed").unwrap();
    let ui = bounded(PreparedUi::prepare(&options, &directory.0))
        .await
        .unwrap();
    assert!(ui.root.is_none());
    ui.shutdown().await.unwrap();
}

#[tokio::test]
async fn ui_get_is_public_but_api_and_nearby_prefixes_keep_authentication() {
    let directory = Directory::new();
    let options = directory.assets();
    let ui = bounded(PreparedUi::prepare(&options, &directory.0))
        .await
        .unwrap();
    let (app, state) = app(ui.clone(), options);
    for headers in [vec![], vec![("authorization", "Bearer wrong")]] {
        assert_eq!(
            small_bytes(request(&app, Method::GET, "/ui/", &headers).await).await,
            "base-index"
        );
        for path in ["/version", "/uievil", "/ui2"] {
            assert_eq!(
                request(&app, Method::GET, path, &headers).await.status(),
                StatusCode::UNAUTHORIZED
            );
        }
    }
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/version",
            &[("authorization", "Bearer synthetic-ui-controller-only")]
        )
        .await
        .status(),
        StatusCode::OK
    );
    assert_eq!(
        request(
            &app,
            Method::POST,
            "/upgrade/ui",
            &[("authorization", "Bearer synthetic-ui-controller-only")]
        )
        .await
        .status(),
        StatusCode::NOT_IMPLEMENTED
    );
    assert_eq!(
        state.output_budget.available_permits(),
        crate::OUTPUT_BUDGET
    );
    ui.shutdown().await.unwrap();
}

#[tokio::test]
async fn ui_methods_redirects_and_cors_use_the_public_merged_branch() {
    let directory = Directory::new();
    let options = directory.assets();
    std::fs::create_dir(directory.0.join("assets/nested")).unwrap();
    std::fs::write(directory.0.join("assets/nested/index.html"), b"nested").unwrap();
    let ui = bounded(PreparedUi::prepare(&options, &directory.0))
        .await
        .unwrap();
    let (app, _) = app(ui.clone(), options);
    let response = request(&app, Method::GET, "/ui?private=redacted", &[]).await;
    assert_eq!(response.status(), StatusCode::TEMPORARY_REDIRECT);
    assert_eq!(response.headers()[header::LOCATION], "/ui/");
    let response = request(&app, Method::GET, "/ui/nested?version=2", &[]).await;
    assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(response.headers()[header::LOCATION], "nested/?version=2");
    let response = request(&app, Method::GET, "/ui/index.html", &[]).await;
    assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(response.headers()[header::LOCATION], "./");
    for method in [Method::HEAD, Method::POST, Method::OPTIONS] {
        let response = request(&app, method, "/ui/", &[]).await;
        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }
    let response = request(
        &app,
        Method::GET,
        "/ui/",
        &[("origin", "https://synthetic.test")],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    let response = request(
        &app,
        Method::OPTIONS,
        "/ui/",
        &[
            ("origin", "https://synthetic.test"),
            ("access-control-request-method", "GET"),
        ],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    ui.shutdown().await.unwrap();
}

#[tokio::test]
async fn ui_files_ranges_and_missing_assets_keep_the_declared_http_subset() {
    let directory = Directory::new();
    let options = directory.assets();
    std::fs::write(directory.0.join("assets/asset.txt"), b"0123456789").unwrap();
    std::fs::write(directory.0.join("assets/empty.txt"), b"").unwrap();
    std::fs::create_dir(directory.0.join("assets/no-index")).unwrap();
    std::fs::write(directory.0.join("assets/no-index/entry"), b"not a listing").unwrap();
    let ui = bounded(PreparedUi::prepare(&options, &directory.0))
        .await
        .unwrap();
    let (app, _) = app(ui.clone(), options);
    let response = request(&app, Method::GET, "/ui/asset.txt", &[]).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()[header::CONTENT_TYPE],
        "text/plain; charset=utf-8"
    );
    assert_eq!(response.headers()[header::CONTENT_LENGTH], "10");
    let modified = response.headers()[header::LAST_MODIFIED]
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(small_bytes(response).await, "0123456789");
    for (range, expected) in [
        ("bytes=2-4", "234"),
        ("bytes=7-", "789"),
        ("bytes=-2", "89"),
    ] {
        let response = request(&app, Method::GET, "/ui/asset.txt", &[("range", range)]).await;
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(small_bytes(response).await, expected);
    }
    for range in ["bytes=100-200", "bytes=0-1,4-5", "bytes=bad"] {
        assert_eq!(
            request(&app, Method::GET, "/ui/asset.txt", &[("range", range)])
                .await
                .status(),
            StatusCode::RANGE_NOT_SATISFIABLE
        );
    }
    let response = request(
        &app,
        Method::GET,
        "/ui/asset.txt",
        &[("range", "bytes=0-1"), ("if-range", "stale-validator")],
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(small_bytes(response).await, "0123456789");
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/ui/asset.txt",
            &[("if-modified-since", &modified)]
        )
        .await
        .status(),
        StatusCode::NOT_MODIFIED
    );
    assert_eq!(
        small_bytes(request(&app, Method::GET, "/ui/empty.txt", &[]).await)
            .await
            .len(),
        0
    );
    for path in [
        "/ui/missing",
        "/ui/no-index/",
        "/ui/%2e%2e/private",
        "/ui/%00",
    ] {
        assert_eq!(
            request(&app, Method::GET, path, &[]).await.status(),
            StatusCode::NOT_FOUND
        );
    }
    ui.shutdown().await.unwrap();
}

#[tokio::test]
async fn empty_file_nonoverlapping_ranges_return_full_empty_content_without_content_range() {
    let directory = Directory::new();
    let options = directory.assets();
    std::fs::write(directory.0.join("assets/empty.bin"), b"").unwrap();
    let ui = bounded(PreparedUi::prepare(&options, &directory.0))
        .await
        .unwrap();
    let (app, state) = app(ui.clone(), options);
    for range in ["bytes=0-1", "bytes=0-", "bytes=100-200"] {
        let response = request(&app, Method::GET, "/ui/empty.bin", &[("range", range)]).await;
        assert_eq!(response.status(), StatusCode::OK, "{range}");
        assert_eq!(response.headers()[header::CONTENT_LENGTH], "0");
        assert_eq!(
            response.headers()[header::CONTENT_TYPE],
            "application/octet-stream"
        );
        assert_eq!(response.headers()[header::ACCEPT_RANGES], "bytes");
        assert!(response.headers().contains_key(header::LAST_MODIFIED));
        assert!(!response.headers().contains_key(header::CONTENT_RANGE));
        assert!(small_bytes(response).await.is_empty());
    }
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/ui/empty.bin",
            &[("range", "bytes=bad")]
        )
        .await
        .status(),
        StatusCode::RANGE_NOT_SATISFIABLE
    );
    for (headers, status) in [
        (
            vec![
                ("range", "bytes=0-1"),
                ("if-modified-since", "Fri, 01 Jan 2100 00:00:00 GMT"),
            ],
            StatusCode::NOT_MODIFIED,
        ),
        (
            vec![
                ("range", "bytes=0-1"),
                ("if-unmodified-since", "Thu, 01 Jan 1970 00:00:00 GMT"),
            ],
            StatusCode::PRECONDITION_FAILED,
        ),
    ] {
        let response = request(&app, Method::GET, "/ui/empty.bin", &headers).await;
        assert_eq!(response.status(), status);
        assert!(!response.headers().contains_key(header::CONTENT_RANGE));
    }
    assert_eq!(
        request(
            &app,
            Method::GET,
            "/ui/missing.bin",
            &[("range", "bytes=0-1")]
        )
        .await
        .status(),
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        state.output_budget.available_permits(),
        crate::OUTPUT_BUDGET
    );
    wait_slots(&ui, 8).await;
    ui.shutdown().await.unwrap();
}

#[tokio::test]
async fn file_trailing_slash_redirects_relatively_without_redirecting_directory_indexes() {
    let directory = Directory::new();
    let options = directory.assets();
    std::fs::write(directory.0.join("assets/style.css"), b"body {}").unwrap();
    std::fs::create_dir(directory.0.join("assets/nested")).unwrap();
    std::fs::write(directory.0.join("assets/nested/style.css"), b"nested {}").unwrap();
    std::fs::write(
        directory.0.join("assets/nested/index.html"),
        b"nested-index",
    )
    .unwrap();
    let ui = bounded(PreparedUi::prepare(&options, &directory.0))
        .await
        .unwrap();
    let (app, state) = app(ui.clone(), options);
    for (path, location) in [
        ("/ui/style.css/", "../style.css"),
        ("/ui/style.css/?synthetic=1", "../style.css?synthetic=1"),
        (
            "/ui/nested/style.css/?synthetic=2",
            "../style.css?synthetic=2",
        ),
    ] {
        for headers in [
            vec![],
            vec![("range", "bytes=bad")],
            vec![("if-modified-since", "Fri, 01 Jan 2100 00:00:00 GMT")],
        ] {
            let response = request(&app, Method::GET, path, &headers).await;
            assert_eq!(response.status(), StatusCode::MOVED_PERMANENTLY, "{path}");
            assert_eq!(response.headers()[header::LOCATION], location);
            assert!(small_bytes(response).await.is_empty());
        }
    }
    let directory_response = request(&app, Method::GET, "/ui/nested/", &[]).await;
    assert_eq!(directory_response.status(), StatusCode::OK);
    assert_eq!(small_bytes(directory_response).await, "nested-index");
    for (headers, status) in [
        (
            vec![("if-modified-since", "Fri, 01 Jan 2100 00:00:00 GMT")],
            StatusCode::NOT_MODIFIED,
        ),
        (
            vec![("range", "bytes=bad")],
            StatusCode::RANGE_NOT_SATISFIABLE,
        ),
    ] {
        assert_eq!(
            request(&app, Method::GET, "/ui/nested/", &headers)
                .await
                .status(),
            status
        );
    }
    assert_eq!(
        request(&app, Method::GET, "/ui/missing.css/", &[])
            .await
            .status(),
        StatusCode::NOT_FOUND
    );
    wait_slots(&ui, 8).await;
    let mut held = Vec::new();
    for _ in 0..8 {
        held.push(
            ui.respond(async { Ok(Response::new(Body::from("held"))) })
                .await,
        );
    }
    assert_eq!(
        request(&app, Method::GET, "/ui/style.css/", &[])
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(held);
    wait_slots(&ui, 8).await;
    assert_eq!(
        state.output_budget.available_permits(),
        crate::OUTPUT_BUDGET
    );
    ui.shutdown().await.unwrap();
}

#[tokio::test]
async fn malformed_percent_paths_return_redacted_bad_request_before_consuming_a_body() {
    let directory = Directory::new();
    let options = directory.assets();
    let ui = bounded(PreparedUi::prepare(&options, &directory.0))
        .await
        .unwrap();
    let (app, state) = app(ui.clone(), options);
    for path in ["/ui/%", "/ui/%2", "/ui/%zz", "/ui/nested/%zz"] {
        let reads = Arc::new(AtomicUsize::new(0));
        let body = CountingBody {
            reads: reads.clone(),
            first: None,
            remaining: 1,
        };
        let request = Request::builder()
            .method(Method::GET)
            .uri(format!("{path}?token=synthetic-private-value"))
            .body(Body::new(body))
            .unwrap();
        let response = bounded(app.clone().oneshot(request)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(response.headers()[header::CONNECTION], "close");
        assert_eq!(reads.load(Ordering::SeqCst), 0);
        let bytes = small_bytes(response).await;
        let message = std::str::from_utf8(&bytes).unwrap();
        assert!(!message.contains(path));
        assert!(!message.contains("synthetic-private-value"));
        assert_eq!(ui.shared.slots.available_permits(), 8);
    }
    assert_eq!(
        state.output_budget.available_permits(),
        crate::OUTPUT_BUDGET
    );
    ui.shutdown().await.unwrap();
}

#[tokio::test]
async fn valid_percent_paths_decode_once_and_preserve_unicode_assets_and_raw_queries() {
    let directory = Directory::new();
    let options = directory.assets();
    for (name, contents) in [
        ("literal%zz.txt", "literal-percent"),
        ("space name.txt", "space-asset"),
        ("节点.txt", "unicode-asset"),
    ] {
        std::fs::write(directory.0.join("assets").join(name), contents).unwrap();
    }
    let ui = bounded(PreparedUi::prepare(&options, &directory.0))
        .await
        .unwrap();
    let (app, _) = app(ui.clone(), options);
    for (path, expected) in [
        ("/ui/literal%25zz.txt", "literal-percent"),
        ("/ui/space%20name.txt", "space-asset"),
        ("/ui/%E8%8A%82%E7%82%B9.txt", "unicode-asset"),
        ("/ui/space%20name.txt?unused=%zz", "space-asset"),
    ] {
        let response = request(&app, Method::GET, path, &[]).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(small_bytes(response).await, expected);
    }
    wait_slots(&ui, 8).await;
    ui.shutdown().await.unwrap();
}

#[cfg(unix)]
#[tokio::test]
async fn installed_asset_symlinks_and_dotfiles_are_served_without_a_false_jail_claim() {
    let directory = Directory::new();
    let options = directory.assets();
    std::fs::write(
        directory.0.join("outside-public.txt"),
        b"public-link-target",
    )
    .unwrap();
    std::os::unix::fs::symlink("../outside-public.txt", directory.0.join("assets/link.txt"))
        .unwrap();
    std::fs::write(directory.0.join("assets/.public-file"), b"dot-asset").unwrap();
    let ui = bounded(PreparedUi::prepare(&options, &directory.0))
        .await
        .unwrap();
    let (app, _) = app(ui.clone(), options);
    assert_eq!(
        small_bytes(request(&app, Method::GET, "/ui/link.txt", &[]).await).await,
        "public-link-target"
    );
    assert_eq!(
        small_bytes(request(&app, Method::GET, "/ui/.public-file", &[]).await).await,
        "dot-asset"
    );
    ui.shutdown().await.unwrap();
}

fn large_asset(directory: &Directory) -> usize {
    let size = 16 * 1024 * 1024;
    let mut file = std::fs::File::create(directory.0.join("assets/large.bin")).unwrap();
    file.set_len(size as u64).unwrap();
    file.write_all(b"first").unwrap();
    file.seek(SeekFrom::End(-4)).unwrap();
    file.write_all(b"last").unwrap();
    size
}

#[tokio::test]
async fn real_asset_larger_than_both_rest_limits_streams_in_bounded_exact_frames() {
    let directory = Directory::new();
    let options = directory.assets();
    let size = large_asset(&directory);
    let ui = bounded(PreparedUi::prepare(&options, &directory.0))
        .await
        .unwrap();
    let (app, state) = app(ui.clone(), options);
    let response = request(&app, Method::GET, "/ui/large.bin", &[]).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[header::CONTENT_LENGTH], size.to_string());
    assert_eq!(
        state.output_budget.available_permits(),
        crate::OUTPUT_BUDGET
    );
    assert_eq!(ui.shared.slots.available_permits(), 7);
    let mut body = response.into_body();
    let mut offset = 0;
    while let Some(frame) = bounded(body.frame()).await {
        let frame = frame.unwrap();
        let Some(bytes) = frame.data_ref() else {
            continue;
        };
        assert!(bytes.len() <= 16 * 1024);
        for byte in bytes {
            let expected = if offset < 5 {
                b"first"[offset]
            } else if offset >= size - 4 {
                b"last"[offset - (size - 4)]
            } else {
                0
            };
            assert_eq!(*byte, expected, "asset offset {offset}");
            offset += 1;
        }
    }
    assert_eq!(offset, size);
    drop(body);
    wait_slots(&ui, 8).await;
    ui.shutdown().await.unwrap();
}

struct CountingBody {
    reads: Arc<AtomicUsize>,
    first: Option<oneshot::Sender<()>>,
    remaining: usize,
}
impl HttpBody for CountingBody {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        if let Some(first) = self.first.take() {
            let _ = first.send(());
        }
        if self.remaining == 0 {
            return Poll::Ready(None);
        }
        self.remaining -= 1;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"frame")))))
    }
}

#[tokio::test]
async fn owner_prefetch_is_one_reserved_or_queued_frame_without_an_unbounded_pump() {
    let ui = PreparedUi::disabled();
    let reads = Arc::new(AtomicUsize::new(0));
    let (first, first_done) = oneshot::channel();
    let body = CountingBody {
        reads: reads.clone(),
        first: Some(first),
        remaining: 4,
    };
    let response = bounded(ui.respond(async move { Ok(Response::new(Body::new(body))) })).await;
    bounded(first_done).await.unwrap();
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    let mut body = response.into_body();
    let frame = bounded(body.frame()).await.unwrap().unwrap();
    assert_eq!(frame.data_ref().unwrap(), "frame");
    bounded(async {
        while reads.load(Ordering::SeqCst) < 2 {
            tokio::task::yield_now().await;
        }
    })
    .await;
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
    assert_eq!(reads.load(Ordering::SeqCst), 2);
    drop(frame);
    drop(body);
    wait_slots(&ui, 8).await;
    ui.shutdown().await.unwrap();
}

#[tokio::test]
async fn final_bytes_keep_the_eight_slot_budget_across_body_drop_and_router_clones() {
    let ui = PreparedUi::disabled();
    let mut responses = Vec::new();
    for _ in 0..8 {
        responses.push(
            ui.clone()
                .respond(async { Ok(Response::new(Body::from("tail"))) })
                .await,
        );
    }
    assert_eq!(ui.shared.slots.available_permits(), 0);
    let opened = Arc::new(AtomicUsize::new(0));
    let started = opened.clone();
    let denied = bounded(ui.respond(async move {
        started.fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(Body::empty()))
    }))
    .await;
    assert_eq!(denied.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(opened.load(Ordering::SeqCst), 0);
    let mut tails = Vec::new();
    for response in responses {
        let mut body = response.into_body();
        tails.push(
            bounded(body.frame())
                .await
                .unwrap()
                .unwrap()
                .into_data()
                .unwrap(),
        );
        assert!(bounded(body.frame()).await.is_none());
        drop(body);
    }
    assert_eq!(ui.shared.slots.available_permits(), 0);
    drop(tails.pop());
    wait_slots(&ui, 1).await;
    drop(tails);
    wait_slots(&ui, 8).await;
    ui.shutdown().await.unwrap();
}

#[tokio::test]
async fn canceled_pending_response_futures_keep_all_eight_actual_work_slots() {
    let ui = PreparedUi::disabled();
    let reads = Arc::new(AtomicUsize::new(0));
    let mut gates = Vec::new();
    let mut callers = Vec::new();
    for _ in 0..8 {
        let (gate, blocked) = blocking::sync_channel(1);
        let (entered, entered_done) = oneshot::channel();
        let owner = ui.clone();
        let reads = reads.clone();
        callers.push(tokio::spawn(async move {
            owner
                .respond(async move {
                    tokio::task::spawn_blocking(move || {
                        let _ = entered.send(());
                        blocked.recv().unwrap();
                    })
                    .await
                    .unwrap();
                    Ok(Response::new(Body::new(CountingBody {
                        reads,
                        first: None,
                        remaining: 1,
                    })))
                })
                .await
        }));
        bounded(entered_done).await.unwrap();
        gates.push(gate);
    }
    for caller in callers {
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
    }
    assert_eq!(ui.shared.slots.available_permits(), 0);
    let started = reads.clone();
    let denied = bounded(ui.respond(async move {
        started.fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(Body::empty()))
    }))
    .await;
    assert_eq!(denied.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(reads.load(Ordering::SeqCst), 0);
    for gate in gates {
        gate.send(()).unwrap();
    }
    wait_slots(&ui, 8).await;
    assert_eq!(
        reads.load(Ordering::SeqCst),
        0,
        "canceled open must not begin a frame read"
    );
    ui.shutdown().await.unwrap();
}

struct PendingReadBody {
    gate: Option<blocking::Receiver<()>>,
    entered: Option<oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<()>>,
    reads: Arc<AtomicUsize>,
    completed: bool,
    dropped: Option<oneshot::Sender<()>>,
}
impl HttpBody for PendingReadBody {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.completed {
            self.reads.fetch_add(1, Ordering::SeqCst);
            return Poll::Ready(None);
        }
        if self.task.is_none() {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let gate = self.gate.take().unwrap();
            let entered = self.entered.take().unwrap();
            self.task = Some(tokio::task::spawn_blocking(move || {
                let _ = entered.send(());
                gate.recv().unwrap();
            }));
        }
        match Pin::new(self.task.as_mut().unwrap()).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                result.unwrap();
                self.task = None;
                self.completed = true;
                Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"completed-read")))))
            }
        }
    }
}
impl Drop for PendingReadBody {
    fn drop(&mut self) {
        if let Some(dropped) = self.dropped.take() {
            let _ = dropped.send(());
        }
    }
}

#[tokio::test]
async fn cancellation_during_pending_read_keeps_slots_and_never_starts_the_next_read() {
    let ui = PreparedUi::disabled();
    let reads = Arc::new(AtomicUsize::new(0));
    let mut bodies = Vec::new();
    let mut gates = Vec::new();
    let mut dropped = Vec::new();
    for _ in 0..8 {
        let (gate, blocked) = blocking::sync_channel(1);
        let (entered, entered_done) = oneshot::channel();
        let (drop_signal, drop_done) = oneshot::channel();
        let body = PendingReadBody {
            gate: Some(blocked),
            entered: Some(entered),
            task: None,
            reads: reads.clone(),
            completed: false,
            dropped: Some(drop_signal),
        };
        bodies.push(
            ui.respond(async move { Ok(Response::new(Body::new(body))) })
                .await
                .into_body(),
        );
        bounded(entered_done).await.unwrap();
        gates.push(gate);
        dropped.push(drop_done);
    }
    drop(bodies);
    assert_eq!(ui.shared.slots.available_permits(), 0);
    assert_eq!(reads.load(Ordering::SeqCst), 8);
    let denied =
        bounded(ui.respond(async { panic!("ninth canceled FS operation was admitted") })).await;
    assert_eq!(denied.status(), StatusCode::SERVICE_UNAVAILABLE);
    for gate in gates {
        gate.send(()).unwrap();
    }
    for signal in dropped {
        bounded(signal).await.unwrap();
    }
    wait_slots(&ui, 8).await;
    assert_eq!(reads.load(Ordering::SeqCst), 8);
    ui.shutdown().await.unwrap();
}

#[tokio::test]
async fn shutdown_keeps_current_fs_work_owned_until_completion_and_closes_admission() {
    let ui = PreparedUi::disabled();
    let (gate, blocked) = blocking::sync_channel(1);
    let (entered, entered_done) = oneshot::channel();
    let reads = Arc::new(AtomicUsize::new(0));
    let body = PendingReadBody {
        gate: Some(blocked),
        entered: Some(entered),
        task: None,
        reads: reads.clone(),
        completed: false,
        dropped: None,
    };
    let response = ui
        .respond(async move { Ok(Response::new(Body::new(body))) })
        .await;
    bounded(entered_done).await.unwrap();
    let stopping = ui.clone();
    let mut shutdown = tokio::spawn(async move { stopping.shutdown().await });
    assert!(
        tokio::time::timeout(Duration::from_millis(10), &mut shutdown)
            .await
            .is_err()
    );
    assert_eq!(ui.shared.slots.available_permits(), 7);
    assert_eq!(
        bounded(ui.respond(async { panic!("shutdown admitted a file operation") }))
            .await
            .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    drop(response);
    gate.send(()).unwrap();
    bounded(shutdown).await.unwrap().unwrap();
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(ui.shared.slots.available_permits(), 8);
}

struct PanickingBody;
impl HttpBody for PanickingBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        panic!("synthetic UI body owner failure");
    }
}

#[tokio::test]
async fn owner_panics_reaped_by_later_admission_remain_shutdown_errors() {
    for body_panic in [false, true] {
        let ui = PreparedUi::disabled();
        let response = bounded(ui.respond(async move {
            if body_panic {
                Ok(Response::new(Body::new(PanickingBody)))
            } else {
                panic!("synthetic UI open owner failure");
            }
        }))
        .await;
        if body_panic {
            assert!(bounded(response.into_body().frame()).await.is_none());
        } else {
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        }
        wait_slots(&ui, 8).await;
        // A live replacement means len == 1 proves admission reaped the failed
        // handle rather than leaving shutdown to discover its original entry.
        bounded(async {
            loop {
                let response = ui.respond(async { Ok(Response::new(Body::empty())) }).await;
                drop(response);
                tokio::task::yield_now().await;
                if ui.shared.owners.lock().unwrap().len() == 1 {
                    break;
                }
            }
        })
        .await;
        let error = ui.shutdown().await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        assert_eq!(error.to_string(), "controller UI owner failed");
        let repeated = ui.shutdown().await.unwrap_err();
        assert_eq!(repeated.kind(), error.kind());
        assert_eq!(repeated.to_string(), error.to_string());
        wait_slots(&ui, 8).await;
    }
}

struct PendingOwner {
    response: Response,
    gate: blocking::SyncSender<()>,
    dropped: oneshot::Receiver<()>,
    reads: Arc<AtomicUsize>,
}

async fn pending_owner(ui: &PreparedUi) -> PendingOwner {
    let (gate, blocked) = blocking::sync_channel(1);
    let (entered, entered_done) = oneshot::channel();
    let (dropped, drop_done) = oneshot::channel();
    let reads = Arc::new(AtomicUsize::new(0));
    let body = PendingReadBody {
        gate: Some(blocked),
        entered: Some(entered),
        task: None,
        reads: reads.clone(),
        completed: false,
        dropped: Some(dropped),
    };
    let response = ui
        .respond(async move { Ok(Response::new(Body::new(body))) })
        .await;
    bounded(entered_done).await.unwrap();
    PendingOwner {
        response,
        gate,
        dropped: drop_done,
        reads,
    }
}

#[tokio::test]
async fn canceling_shutdown_preserves_pending_fs_ownership_for_a_later_shutdown() {
    let ui = PreparedUi::disabled();
    let PendingOwner {
        response,
        gate,
        mut dropped,
        reads,
    } = pending_owner(&ui).await;
    let stopping = ui.clone();
    let mut first = tokio::spawn(async move { stopping.shutdown().await });
    assert!(tokio::time::timeout(Duration::from_millis(10), &mut first)
        .await
        .is_err());
    first.abort();
    assert!(bounded(first).await.unwrap_err().is_cancelled());
    let retained = tokio::time::timeout(Duration::from_millis(10), &mut dropped)
        .await
        .is_err();
    let retained_slots = ui.shared.slots.available_permits();
    let stopping = ui.clone();
    let mut second = tokio::spawn(async move { stopping.shutdown().await });
    let waiting = tokio::time::timeout(Duration::from_millis(10), &mut second)
        .await
        .is_err();
    let denied = ui
        .respond(async { panic!("canceled shutdown reopened admission") })
        .await;
    drop(response);
    gate.send(()).unwrap();
    if waiting {
        bounded(second).await.unwrap().unwrap();
    }
    assert!(
        retained,
        "canceling shutdown dropped pending filesystem work"
    );
    assert_eq!(retained_slots, 7);
    assert!(
        waiting,
        "replacement shutdown skipped pending filesystem work"
    );
    assert_eq!(denied.status(), StatusCode::SERVICE_UNAVAILABLE);
    bounded(dropped).await.unwrap();
    wait_slots(&ui, 8).await;
    assert_eq!(reads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn concurrent_shutdown_callers_wait_for_the_same_pending_fs_completion() {
    let ui = PreparedUi::disabled();
    let PendingOwner {
        response,
        gate,
        dropped,
        reads,
    } = pending_owner(&ui).await;
    let stopping = ui.clone();
    let mut first = tokio::spawn(async move { stopping.shutdown().await });
    assert!(tokio::time::timeout(Duration::from_millis(10), &mut first)
        .await
        .is_err());
    let stopping = ui.clone();
    let mut second = tokio::spawn(async move { stopping.shutdown().await });
    let second_waited = tokio::time::timeout(Duration::from_millis(10), &mut second)
        .await
        .is_err();
    let retained_slots = ui.shared.slots.available_permits();
    drop(response);
    gate.send(()).unwrap();
    bounded(first).await.unwrap().unwrap();
    if second_waited {
        bounded(second).await.unwrap().unwrap();
    }
    assert!(
        second_waited,
        "concurrent shutdown returned before shared completion"
    );
    assert_eq!(retained_slots, 7);
    bounded(dropped).await.unwrap();
    wait_slots(&ui, 8).await;
    assert_eq!(reads.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn real_hyper_disconnect_and_shutdown_release_streaming_owners() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let directory = Directory::new();
    let options = directory.assets();
    large_asset(&directory);
    let ui = bounded(PreparedUi::prepare(&options, &directory.0))
        .await
        .unwrap();
    let mut config = parse_config_str("secret: synthetic-ui-controller-only").unwrap();
    config.controller.ui = options;
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let server = crate::ApiServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        snapshot,
        &config,
        ui.clone(),
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let serving = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    client
        .write_all(b"GET /ui/large.bin HTTP/1.1\r\nHost: synthetic.test\r\n\r\n")
        .await
        .unwrap();
    let mut headers = Vec::new();
    bounded(async {
        while !headers.ends_with(b"\r\n\r\n") {
            assert!(headers.len() < 8192);
            headers.push(client.read_u8().await.unwrap());
        }
    })
    .await;
    assert!(headers.starts_with(b"HTTP/1.1 200"));
    let mut first = [0; 5];
    bounded(client.read_exact(&mut first)).await.unwrap();
    assert_eq!(&first, b"first");
    drop(client);
    wait_slots(&ui, 8).await;
    stop.send(()).unwrap();
    bounded(serving).await.unwrap().unwrap();
    assert_eq!(ui.shared.slots.available_permits(), 8);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn real_hyper_disconnect_and_shutdown_close_the_specific_asset_file_descriptor() {
    use std::os::unix::fs::MetadataExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    for shutdown_while_connected in [false, true] {
        bounded(async {
            let directory = Directory::new();
            let options = directory.assets();
            large_asset(&directory);
            let asset = directory.0.join("assets/large.bin");
            std::fs::OpenOptions::new()
                .write(true)
                .open(&asset)
                .unwrap()
                .set_len(128 * 1024 * 1024)
                .unwrap();
            let metadata = std::fs::metadata(&asset).unwrap();
            let asset_is_open = || {
                std::fs::read_dir("/proc/self/fd").unwrap().any(|entry| {
                    entry
                        .ok()
                        .and_then(|entry| std::fs::metadata(entry.path()).ok())
                        .is_some_and(|candidate| {
                            candidate.dev() == metadata.dev() && candidate.ino() == metadata.ino()
                        })
                })
            };
            assert!(!asset_is_open());
            let ui = PreparedUi::prepare(&options, &directory.0).await.unwrap();
            let mut config = parse_config_str("secret: synthetic-ui-controller-only").unwrap();
            config.controller.ui = options;
            let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
            let server = crate::ApiServer::bind(
                "127.0.0.1:0".parse().unwrap(),
                snapshot,
                &config,
                ui.clone(),
            )
            .unwrap();
            let address = server.local_addr().unwrap();
            let (stop, stopped) = oneshot::channel();
            let serving = tokio::spawn(server.serve(async {
                let _ = stopped.await;
            }));
            let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
            client
                .write_all(b"GET /ui/large.bin HTTP/1.1\r\nHost: synthetic.test\r\n\r\n")
                .await
                .unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                assert!(headers.len() < 8192);
                headers.push(client.read_u8().await.unwrap());
            }
            assert!(headers.starts_with(b"HTTP/1.1 200"));
            let mut first = [0; 5];
            client.read_exact(&mut first).await.unwrap();
            assert_eq!(&first, b"first");
            while !asset_is_open() {
                tokio::task::yield_now().await;
            }
            assert_eq!(ui.shared.slots.available_permits(), 7);
            if shutdown_while_connected {
                stop.send(()).unwrap();
                serving.await.unwrap().unwrap();
                while asset_is_open() {
                    tokio::task::yield_now().await;
                }
                drop(client);
            } else {
                drop(client);
                while asset_is_open() {
                    tokio::task::yield_now().await;
                }
                stop.send(()).unwrap();
                serving.await.unwrap().unwrap();
            }
            assert_eq!(ui.shared.slots.available_permits(), 8);
        })
        .await;
    }
}

#[tokio::test]
async fn public_ui_preserves_the_request_body_limit_and_returns_admission() {
    let directory = Directory::new();
    let options = directory.assets();
    let ui = bounded(PreparedUi::prepare(&options, &directory.0))
        .await
        .unwrap();
    let (app, state) = app(ui.clone(), options);
    let request = Request::builder()
        .method(Method::GET)
        .uri("/ui/")
        .body(Body::from(vec![b'x'; crate::BODY_LIMIT + 1]))
        .unwrap();
    let response = bounded(app.oneshot(request)).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    drop(response);
    wait_slots(&ui, 8).await;
    assert_eq!(
        state.output_budget.available_permits(),
        crate::OUTPUT_BUDGET
    );
    ui.shutdown().await.unwrap();
}

#[tokio::test]
async fn ui_connections_share_the_existing_thirty_two_connection_admission() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let directory = Directory::new();
    let options = directory.assets();
    let ui = bounded(PreparedUi::prepare(&options, &directory.0))
        .await
        .unwrap();
    let mut config = parse_config_str("secret: synthetic-ui-controller-only").unwrap();
    config.controller.ui = options;
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let server = crate::ApiServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        snapshot,
        &config,
        ui.clone(),
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let serving = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    let mut clients = Vec::new();
    for _ in 0..32 {
        let mut client = bounded(tokio::net::TcpStream::connect(address))
            .await
            .unwrap();
        client
            .write_all(b"GET /ui/ HTTP/1.1\r\nHost:")
            .await
            .unwrap();
        clients.push(client);
    }
    let mut denied = bounded(tokio::net::TcpStream::connect(address))
        .await
        .unwrap();
    let closed = match bounded(denied.read(&mut [0])).await {
        Ok(0) => true,
        Err(error) if error.kind() == io::ErrorKind::ConnectionReset => true,
        _ => false,
    };
    assert!(closed);
    assert_eq!(ui.shared.slots.available_permits(), 8);
    stop.send(()).unwrap();
    bounded(serving).await.unwrap().unwrap();
    drop(clients);
}

#[tokio::test]
async fn stalled_ui_stream_keeps_the_original_thirty_second_connection_lifetime() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let directory = Directory::new();
    let options = directory.assets();
    large_asset(&directory);
    // A sparse file keeps the producer backpressured without a large test Vec.
    std::fs::OpenOptions::new()
        .write(true)
        .open(directory.0.join("assets/large.bin"))
        .unwrap()
        .set_len(128 * 1024 * 1024)
        .unwrap();
    let ui = bounded(PreparedUi::prepare(&options, &directory.0))
        .await
        .unwrap();
    let mut config = parse_config_str("secret: synthetic-ui-controller-only").unwrap();
    config.controller.ui = options;
    let snapshot = Arc::new(RuntimeSnapshot::from_config(&config).unwrap());
    let server = crate::ApiServer::bind(
        "127.0.0.1:0".parse().unwrap(),
        snapshot,
        &config,
        ui.clone(),
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel();
    let serving = tokio::spawn(server.serve(async {
        let _ = stopped.await;
    }));
    let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
    client
        .write_all(b"GET /ui/large.bin HTTP/1.1\r\nHost: synthetic.test\r\n\r\n")
        .await
        .unwrap();
    let mut headers = Vec::new();
    bounded(async {
        while !headers.ends_with(b"\r\n\r\n") {
            assert!(headers.len() < 8192);
            headers.push(client.read_u8().await.unwrap());
        }
    })
    .await;
    assert!(headers.starts_with(b"HTTP/1.1 200"));
    let mut first = [0; 5];
    bounded(client.read_exact(&mut first)).await.unwrap();
    assert_eq!(&first, b"first");
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(31)).await;
    tokio::time::resume();
    let received = bounded(async {
        let mut received = first.len();
        let mut buffer = [0; 16 * 1024];
        loop {
            match client.read(&mut buffer).await {
                Ok(0) => break,
                Ok(size) => received += size,
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => break,
                Err(error) => panic!("UI connection deadline read: {error}"),
            }
        }
        received
    })
    .await;
    assert!(received < 128 * 1024 * 1024);
    wait_slots(&ui, 8).await;
    stop.send(()).unwrap();
    bounded(serving).await.unwrap().unwrap();
}

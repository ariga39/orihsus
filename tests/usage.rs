use std::fs;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use orihsus::audit::fingerprint;
use orihsus::config::Secret;
use orihsus::pool::{AttemptResult, KeyPool, NoJitter, PoolPolicy};
use orihsus::usage::{Clock, UsageFetchError, UsageFetcher, UsageHistoryWriter, UsageMonitor};
use tempfile::TempDir;

fn pool() -> Arc<KeyPool> {
    pool_with_keys(&["key-a", "key-b"])
}

fn pool_with_keys(keys: &[&str]) -> Arc<KeyPool> {
    Arc::new(
        KeyPool::with_jitter(
            keys.iter().map(|key| Secret::new(*key)).collect(),
            PoolPolicy {
                backoff_initial: Duration::from_secs(5),
                backoff_max: Duration::from_secs(60),
                breaker_threshold: 5,
                breaker_cooldown: Duration::from_secs(60),
                wait_timeout: Duration::from_secs(30),
                max_attempts: 2,
            },
            Arc::new(NoJitter),
        )
        .unwrap(),
    )
}

struct FixedClock(DateTime<Utc>);
impl Clock for FixedClock {
    fn now(&self) -> DateTime<Utc> {
        self.0
    }
}

struct StaticFetcher(&'static [u8]);
#[async_trait]
impl UsageFetcher for StaticFetcher {
    async fn fetch(&self, _key: &Secret) -> Result<Vec<u8>, UsageFetchError> {
        Ok(self.0.to_vec())
    }
}

struct ErrorFetcher;
#[async_trait]
impl UsageFetcher for ErrorFetcher {
    async fn fetch(&self, _key: &Secret) -> Result<Vec<u8>, UsageFetchError> {
        Err(UsageFetchError::Timeout)
    }
}

#[tokio::test]
async fn successful_polls_write_redacted_daily_usage_history() {
    let dir = TempDir::new().unwrap();
    let mut writer = UsageHistoryWriter::start(dir.path());
    let sink = writer.sink();
    let key = Secret::new("history-raw-key-must-not-leak");
    let body = br#"{"usage":{"rolling":{"status":"ok","percent":12.5,"resetsAt":"2026-08-15T00:00:00Z"},"weekly":{"status":"ok","percent":42,"resetsAt":"2026-08-20T00:00:00Z"},"monthly":{"status":"rate-limited","percent":100,"resetsAt":"2026-09-01T00:00:00Z"}}}"#;

    for timestamp in ["2026-08-14T23:59:00Z", "2026-08-15T00:01:00Z"] {
        UsageMonitor::poll_once_with_history(
            &StaticFetcher(body),
            &FixedClock(timestamp.parse().unwrap()),
            80.0,
            std::slice::from_ref(&key),
            &pool(),
            Some(&sink),
        )
        .await;
    }
    drop(sink);
    writer.shutdown();

    for day in ["2026-08-14", "2026-08-15"] {
        let text = fs::read_to_string(dir.path().join(format!("{day}.jsonl"))).unwrap();
        assert!(!text.contains(key.as_str()), "raw key leaked into history");
        let value: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(value["timestamp"].as_str().unwrap()[..10], *day);
        assert_eq!(value["key_fingerprint"], fingerprint(key.as_str()));
        assert_eq!(value["rolling"]["status"], "ok");
        assert_eq!(value["rolling"]["percent"], 12.5);
        assert_eq!(value["rolling"]["resetsAt"], "2026-08-15T00:00:00Z");
        assert_eq!(value["weekly"]["percent"].as_f64(), Some(42.0));
        assert_eq!(value["monthly"]["status"], "rate-limited");
    }
}

#[tokio::test]
async fn usage_history_write_failure_does_not_block_cooldown() {
    let dir = TempDir::new().unwrap();
    let not_a_directory = dir.path().join("blocked");
    fs::write(&not_a_directory, "file").unwrap();
    let mut writer = UsageHistoryWriter::start(&not_a_directory);
    let sink = writer.sink();
    let now = "2026-08-14T12:00:00Z".parse().unwrap();
    let target_pool = pool();

    UsageMonitor::poll_once_with_history(
        &StaticFetcher(
            br#"{"usage":{"rolling":{"percent":90,"resetsAt":"2026-08-14T12:10:00Z"}}}"#,
        ),
        &FixedClock(now),
        80.0,
        &[Secret::new("key-a")],
        &target_pool,
        Some(&sink),
    )
    .await;

    let mut request = target_pool.request();
    let selected = match request.next().await {
        AttemptResult::Selected(selected) => selected,
        other => panic!("expected selected key, got {other:?}"),
    };
    assert_eq!(selected.fingerprint(), fingerprint("key-b"));
    drop(sink);
    writer.shutdown();
    assert_eq!(writer.write_failures(), 1);
}

#[tokio::test(start_paused = true)]
async fn rolling_percent_at_threshold_cools_the_key_until_its_reset() {
    let pool = pool();
    let now = "2026-08-14T12:00:00Z".parse().unwrap();
    let fetcher =
        StaticFetcher(br#"{"usage":{"rolling":{"percent":80,"resetsAt":"2026-08-14T12:10:00Z"}}}"#);

    UsageMonitor::poll_once(
        &fetcher,
        &FixedClock(now),
        80.0,
        &[Secret::new("key-a")],
        &pool,
    )
    .await;

    let mut req = pool.request();
    let selected = match req.next().await {
        AttemptResult::Selected(selected) => selected,
        other => panic!("expected selected key, got {other:?}"),
    };
    assert_eq!(selected.fingerprint(), fingerprint("key-b"));
}

#[tokio::test(start_paused = true)]
async fn multiple_triggered_windows_cool_until_the_latest_reset() {
    let pool = Arc::new(
        KeyPool::with_jitter(
            vec![Secret::new("key-a")],
            PoolPolicy {
                backoff_initial: Duration::from_secs(5),
                backoff_max: Duration::from_secs(60),
                breaker_threshold: 5,
                breaker_cooldown: Duration::from_secs(60),
                wait_timeout: Duration::from_secs(30),
                max_attempts: 1,
            },
            Arc::new(NoJitter),
        )
        .unwrap(),
    );
    let now = "2026-08-14T12:00:00Z".parse().unwrap();
    let fetcher = StaticFetcher(br#"{"usage":{"rolling":{"percent":85,"resetsAt":"2026-08-14T12:00:10Z"},"weekly":{"percent":90,"resetsAt":"2026-08-14T12:00:20Z"}}}"#);
    UsageMonitor::poll_once(
        &fetcher,
        &FixedClock(now),
        80.0,
        &[Secret::new("key-a")],
        &pool,
    )
    .await;

    let mut req = pool.request();
    let handle = tokio::spawn(async move { req.next().await });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(19)).await;
    assert!(
        !handle.is_finished(),
        "earlier rolling reset must not recover key"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(matches!(handle.await.unwrap(), AttemptResult::Selected(_)));
}

#[tokio::test(start_paused = true)]
async fn top_level_rate_limited_uses_the_latest_valid_window_reset() {
    let pool = pool();
    let now = "2026-08-14T12:00:00Z".parse().unwrap();
    let fetcher = StaticFetcher(br#"{"status":"rate-limited","usage":{"rolling":{"percent":10,"resetsAt":"2026-08-14T12:05:00Z"},"weekly":{"percent":20,"resetsAt":"2026-08-14T12:20:00Z"}}}"#);
    UsageMonitor::poll_once(
        &fetcher,
        &FixedClock(now),
        80.0,
        &[Secret::new("key-a")],
        &pool,
    )
    .await;
    let mut req = pool.request();
    let selected = match req.next().await {
        AttemptResult::Selected(s) => s,
        other => panic!("{other:?}"),
    };
    assert_eq!(selected.fingerprint(), fingerprint("key-b"));
}

#[tokio::test(start_paused = true)]
async fn percentages_below_threshold_leave_the_pool_unchanged() {
    let pool = pool();
    let now = "2026-08-14T12:00:00Z".parse().unwrap();
    let fetcher = StaticFetcher(br#"{"usage":{"rolling":{"percent":79.9,"resetsAt":"2026-08-14T13:00:00Z"},"weekly":{"percent":20,"resetsAt":"2026-08-20T12:00:00Z"}}}"#);
    UsageMonitor::poll_once(
        &fetcher,
        &FixedClock(now),
        80.0,
        &[Secret::new("key-a")],
        &pool,
    )
    .await;
    let mut req = pool.request();
    let selected = match req.next().await {
        AttemptResult::Selected(s) => s,
        other => panic!("{other:?}"),
    };
    assert_eq!(selected.fingerprint(), fingerprint("key-a"));
}

#[tokio::test(start_paused = true)]
async fn past_or_invalid_resets_fail_open() {
    let pool = pool();
    let now = "2026-08-14T12:00:00Z".parse().unwrap();
    let fetcher = StaticFetcher(br#"{"usage":{"rolling":{"percent":99,"resetsAt":"not-a-date"},"weekly":{"percent":99,"resetsAt":"2026-08-14T11:59:59Z"}}}"#);
    UsageMonitor::poll_once(
        &fetcher,
        &FixedClock(now),
        80.0,
        &[Secret::new("key-a")],
        &pool,
    )
    .await;
    let mut req = pool.request();
    let selected = match req.next().await {
        AttemptResult::Selected(s) => s,
        other => panic!("{other:?}"),
    };
    assert_eq!(selected.fingerprint(), fingerprint("key-a"));
}

#[tokio::test(start_paused = true)]
async fn fetch_and_json_errors_fail_open() {
    let pool = pool();
    let now = "2026-08-14T12:00:00Z".parse().unwrap();
    UsageMonitor::poll_once(
        &ErrorFetcher,
        &FixedClock(now),
        80.0,
        &[Secret::new("key-a")],
        &pool,
    )
    .await;
    UsageMonitor::poll_once(
        &StaticFetcher(b"not-json"),
        &FixedClock(now),
        80.0,
        &[Secret::new("key-a")],
        &pool,
    )
    .await;
    let mut req = pool.request();
    let selected = match req.next().await {
        AttemptResult::Selected(s) => s,
        other => panic!("{other:?}"),
    };
    assert_eq!(selected.fingerprint(), fingerprint("key-a"));
}

#[tokio::test(start_paused = true)]
async fn window_rate_limited_cools_without_a_percentage() {
    let pool = pool();
    let now = "2026-08-14T12:00:00Z".parse().unwrap();
    let fetcher = StaticFetcher(
        br#"{"usage":{"monthly":{"status":"rate-limited","resetsAt":"2026-09-01T00:00:00Z"}}}"#,
    );
    UsageMonitor::poll_once(
        &fetcher,
        &FixedClock(now),
        80.0,
        &[Secret::new("key-a")],
        &pool,
    )
    .await;
    let mut req = pool.request();
    let selected = match req.next().await {
        AttemptResult::Selected(s) => s,
        other => panic!("{other:?}"),
    };
    assert_eq!(selected.fingerprint(), fingerprint("key-b"));
}

async fn start_http(app: axum::Router) -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(orihsus::server::serve(
        listener,
        app,
        orihsus::server::Http1Limits {
            header_read_timeout: Duration::from_secs(5),
            max_header_bytes: 32 * 1024,
        },
        Arc::new(tokio::sync::Semaphore::new(16)),
        Duration::from_secs(5),
        std::future::pending(),
    ));
    addr
}

#[tokio::test]
async fn http_adapter_uses_fixed_get_endpoint_and_bearer_header() {
    use axum::http::{HeaderMap, Method};
    use axum::routing::get;
    let app = axum::Router::new().route(
        "/zen/go/v1/usage",
        get(|method: Method, headers: HeaderMap| async move {
            assert_eq!(method, Method::GET);
            assert_eq!(
                headers.get("authorization").unwrap(),
                "Bearer adapter-secret"
            );
            assert_eq!(headers.get("accept").unwrap(), "application/json");
            br#"{"usage":{}}"#.as_slice()
        }),
    );
    let addr = start_http(app).await;
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let fetcher = orihsus::usage::HttpUsageFetcher::for_test_endpoint(
        client,
        format!("http://127.0.0.1:{}/zen/go/v1/usage", addr.port())
            .parse()
            .unwrap(),
    );
    #[cfg(not(feature = "loadtest-insecure-upstream"))]
    assert_eq!(
        orihsus::usage::HttpUsageFetcher::endpoint().as_str(),
        "https://opencode.ai/zen/go/v1/usage"
    );
    #[cfg(feature = "loadtest-insecure-upstream")]
    assert_eq!(
        orihsus::usage::HttpUsageFetcher::endpoint().as_str(),
        "https://127.0.0.1:18443/v1/usage"
    );
    assert_eq!(
        fetcher.fetch(&Secret::new("adapter-secret")).await.unwrap(),
        br#"{"usage":{}}"#
    );
}

#[tokio::test]
async fn http_adapter_classifies_non_success_without_exposing_key_or_body() {
    use axum::http::StatusCode;
    use axum::routing::get;
    let app = axum::Router::new().route(
        "/zen/go/v1/usage",
        get(|| async { (StatusCode::UNAUTHORIZED, "response-body-must-not-leak") }),
    );
    let addr = start_http(app).await;
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let fetcher = orihsus::usage::HttpUsageFetcher::for_test_endpoint(
        client,
        format!("http://127.0.0.1:{}/zen/go/v1/usage", addr.port())
            .parse()
            .unwrap(),
    );
    let err = fetcher
        .fetch(&Secret::new("raw-key-must-not-leak"))
        .await
        .unwrap_err();
    let rendered = format!("{err:?} {fetcher:?}");
    assert_eq!(err, UsageFetchError::HttpStatus);
    assert!(!rendered.contains("raw-key-must-not-leak"));
    assert!(!rendered.contains("response-body-must-not-leak"));
}

#[tokio::test]
async fn http_adapter_rejects_response_bodies_over_sixty_four_kibibytes() {
    use axum::routing::get;
    let body = vec![b'x'; 64 * 1024 + 1];
    let app = axum::Router::new().route(
        "/zen/go/v1/usage",
        get(move || {
            let body = body.clone();
            async move { body }
        }),
    );
    let addr = start_http(app).await;
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let fetcher = orihsus::usage::HttpUsageFetcher::for_test_endpoint(
        client,
        format!("http://127.0.0.1:{}/zen/go/v1/usage", addr.port())
            .parse()
            .unwrap(),
    );
    assert_eq!(
        fetcher.fetch(&Secret::new("key")).await.unwrap_err(),
        UsageFetchError::BodyTooLarge
    );
}

#[tokio::test(start_paused = true)]
async fn http_adapter_times_out_the_whole_request_after_ten_seconds() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (_socket, _) = listener.accept().await.unwrap();
        std::future::pending::<()>().await;
    });
    let client = reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let fetcher = orihsus::usage::HttpUsageFetcher::for_test_endpoint(
        client,
        format!("http://127.0.0.1:{}/zen/go/v1/usage", addr.port())
            .parse()
            .unwrap(),
    );
    let handle = tokio::spawn(async move { fetcher.fetch(&Secret::new("timeout-key")).await });
    for _ in 0..4 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(9)).await;
    assert!(
        !handle.is_finished(),
        "must allow the request for nine seconds"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    tokio::task::yield_now().await;
    assert_eq!(handle.await.unwrap().unwrap_err(), UsageFetchError::Timeout);
}

struct RecordingFetcher(tokio::sync::mpsc::UnboundedSender<String>);
#[async_trait]
impl UsageFetcher for RecordingFetcher {
    async fn fetch(&self, key: &Secret) -> Result<Vec<u8>, UsageFetchError> {
        self.0.send(key.as_str().to_string()).unwrap();
        Ok(br#"{}"#.to_vec())
    }
}

#[tokio::test(start_paused = true)]
async fn monitor_polls_immediately_on_startup() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let monitor = UsageMonitor::start_with(
        orihsus::config::Usage {
            soft_threshold_percent: 80.0,
            poll_interval: Duration::from_secs(300),
        },
        vec![Secret::new("key-a")],
        pool(),
        Arc::new(RecordingFetcher(tx)),
        Arc::new(FixedClock("2026-08-14T12:00:00Z".parse().unwrap())),
    );
    tokio::task::yield_now().await;
    assert_eq!(rx.try_recv().unwrap(), "key-a");
    monitor.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn replacing_keys_immediately_polls_only_the_new_generation() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let monitor = UsageMonitor::start_with(
        orihsus::config::Usage {
            soft_threshold_percent: 80.0,
            poll_interval: Duration::from_secs(300),
        },
        vec![Secret::new("old")],
        pool(),
        Arc::new(RecordingFetcher(tx)),
        Arc::new(FixedClock("2026-08-14T12:00:00Z".parse().unwrap())),
    );
    tokio::task::yield_now().await;
    assert_eq!(rx.try_recv().unwrap(), "old");
    monitor.replace_keys(vec![Secret::new("new")]);
    tokio::task::yield_now().await;
    assert_eq!(rx.try_recv().unwrap(), "new");
    assert!(rx.try_recv().is_err());
    monitor.shutdown().await;
}

struct GatedFetcher {
    seen: tokio::sync::mpsc::UnboundedSender<String>,
    release_first: Arc<tokio::sync::Notify>,
}
#[async_trait]
impl UsageFetcher for GatedFetcher {
    async fn fetch(&self, key: &Secret) -> Result<Vec<u8>, UsageFetchError> {
        self.seen.send(key.as_str().to_string()).unwrap();
        if key.as_str() == "first" {
            self.release_first.notified().await;
        }
        Ok(br#"{}"#.to_vec())
    }
}

#[tokio::test(start_paused = true)]
async fn one_slow_key_does_not_block_other_keys_in_the_same_round() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let release = Arc::new(tokio::sync::Notify::new());
    let monitor = UsageMonitor::start_with(
        orihsus::config::Usage {
            soft_threshold_percent: 80.0,
            poll_interval: Duration::from_secs(300),
        },
        vec![Secret::new("first"), Secret::new("second")],
        pool(),
        Arc::new(GatedFetcher {
            seen: tx,
            release_first: release.clone(),
        }),
        Arc::new(FixedClock("2026-08-14T12:00:00Z".parse().unwrap())),
    );
    tokio::task::yield_now().await;
    assert_eq!(rx.try_recv().unwrap(), "first");
    assert_eq!(
        rx.try_recv().unwrap(),
        "second",
        "slow first key must not serialize the round"
    );
    release.notify_waiters();
    monitor.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn rounds_never_overlap_and_shutdown_joins_the_worker() {
    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
    let release = Arc::new(tokio::sync::Notify::new());
    let monitor = UsageMonitor::start_with(
        orihsus::config::Usage {
            soft_threshold_percent: 80.0,
            poll_interval: Duration::from_secs(30),
        },
        vec![Secret::new("first")],
        pool(),
        Arc::new(GatedFetcher {
            seen: tx,
            release_first: release.clone(),
        }),
        Arc::new(FixedClock("2026-08-14T12:00:00Z".parse().unwrap())),
    );
    tokio::task::yield_now().await;
    assert_eq!(rx.try_recv().unwrap(), "first");
    tokio::time::advance(Duration::from_secs(60)).await;
    tokio::task::yield_now().await;
    assert!(
        rx.try_recv().is_err(),
        "no second round while first is in flight"
    );
    release.notify_waiters();
    monitor.shutdown().await;
    tokio::time::advance(Duration::from_secs(60)).await;
    tokio::task::yield_now().await;
    assert!(
        rx.try_recv().is_err(),
        "joined worker cannot poll after shutdown"
    );
}
#[tokio::test(start_paused = true)]
async fn only_complete_quota_samples_can_shorten_an_existing_deadline() {
    let p = pool_with_keys(&["key-a", "key-b", "key-c"]);
    let keys = [Secret::new("key-a")];
    let clock = FixedClock("2026-08-14T12:00:00Z".parse().unwrap());
    let old = Duration::from_secs(86400);
    p.report_proactive_cooldown(&fingerprint("key-a"), old);
    let partial = StaticFetcher(br#"{"rolling":{"percent":95,"resetsAt":"2026-08-14T12:01:00Z"}}"#);
    let malformed = StaticFetcher(br#"{"rolling":{"percent":0,"resetsAt":"invalid"},"weekly":{"percent":0,"resetsAt":"2026-08-15T00:00:00Z"},"monthly":{"percent":0,"resetsAt":"2026-09-01T00:00:00Z"}}"#);
    let remaining = || {
        p.status_snapshot()
            .into_iter()
            .find(|key| key.cooling_reason.is_some())
            .unwrap()
            .cooling_remaining
    };
    for fetcher in [
        &ErrorFetcher as &dyn UsageFetcher,
        &StaticFetcher(b"{"),
        &partial,
        &malformed,
    ] {
        UsageMonitor::poll_once(fetcher, &clock, 95.0, &keys, &p).await;
        assert_eq!(remaining(), Some(old));
    }
    let shorter = StaticFetcher(br#"{"rolling":{"percent":95,"resetsAt":"2026-08-14T12:01:00Z"},"weekly":{"percent":0,"resetsAt":"2026-08-15T00:00:00Z"},"monthly":{"percent":0,"resetsAt":"2026-09-01T00:00:00Z"}}"#);
    UsageMonitor::poll_once(&shorter, &clock, 95.0, &keys, &p).await;
    assert_eq!(remaining(), Some(Duration::from_secs(60)));
    let AttemptResult::Selected(selected) = p.request().next().await else {
        panic!("expected a healthy key");
    };
    assert_eq!(selected.fingerprint(), fingerprint("key-b"));
}

#[tokio::test(start_paused = true)]
async fn healthy_poll_preserves_overlapping_request_backoff_and_breaker() {
    use orihsus::pool::Failure;
    for reason in ["rate_limited", "circuit_breaker"] {
        let p = pool();
        let AttemptResult::Selected(selected) = p.request().next().await else {
            panic!("expected first key")
        };
        p.report_proactive_cooldown(selected.fingerprint(), Duration::from_secs(3600));
        if reason == "rate_limited" {
            p.report_failure(
                &selected,
                Failure::RateLimited {
                    retry_after: Some(Duration::from_secs(60)),
                },
            );
        } else {
            for _ in 0..5 {
                p.report_failure(&selected, Failure::Network);
            }
        }
        let healthy = StaticFetcher(br#"{"rolling":{"percent":0,"resetsAt":"2026-08-14T12:01:00Z"},"weekly":{"percent":0,"resetsAt":"2026-08-15T00:00:00Z"},"monthly":{"percent":0,"resetsAt":"2026-09-01T00:00:00Z"}}"#);
        UsageMonitor::poll_once(
            &healthy,
            &FixedClock("2026-08-14T12:00:00Z".parse().unwrap()),
            95.0,
            &[Secret::new("key-a")],
            &p,
        )
        .await;
        assert!(p
            .status_snapshot()
            .iter()
            .any(|key| key.cooling_reason == Some(reason)
                && key.cooling_remaining == Some(Duration::from_secs(60))));
    }
}
const HEALTHY_QUOTA: StaticFetcher = StaticFetcher(br#"{"rolling":{"percent":0,"resetsAt":"2026-08-14T12:01:00Z"},"weekly":{"percent":0,"resetsAt":"2026-08-15T00:00:00Z"},"monthly":{"percent":0,"resetsAt":"2026-09-01T00:00:00Z"}}"#);

async fn poll_key(p: &Arc<KeyPool>, key: &str, sample: &StaticFetcher) {
    UsageMonitor::poll_once(
        sample,
        &FixedClock("2026-08-14T12:00:00Z".parse().unwrap()),
        95.0,
        &[Secret::new(key)],
        p,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn quota_recovery_keeps_routing_to_the_first_recovered_key() {
    let p = pool();
    for key in ["key-a", "key-b"] {
        p.report_proactive_cooldown(&fingerprint(key), Duration::from_secs(120));
    }
    for recovered in ["key-a", "key-b"] {
        poll_key(&p, recovered, &HEALTHY_QUOTA).await;
        let AttemptResult::Selected(selected) = p.request().next().await else {
            panic!("expected recovered key")
        };
        assert_eq!(selected.fingerprint(), fingerprint("key-a"));
    }
}

#[tokio::test(start_paused = true)]
async fn quota_recovery_is_sticky_when_the_second_key_recovers_first() {
    let p = pool();
    for key in ["key-a", "key-b"] {
        p.report_proactive_cooldown(&fingerprint(key), Duration::from_secs(120));
    }
    poll_key(&p, "key-b", &HEALTHY_QUOTA).await;
    assert_eq!(
        expect_selected_fingerprint(&p).await,
        fingerprint("key-b"),
        "the first recovered key becomes the fallback"
    );
    poll_key(&p, "key-a", &HEALTHY_QUOTA).await;
    assert_eq!(
        expect_selected_fingerprint(&p).await,
        fingerprint("key-b"),
        "a later recovery must not displace the serving fallback"
    );
}

async fn expect_selected_fingerprint(p: &Arc<KeyPool>) -> String {
    let AttemptResult::Selected(selected) = p.request().next().await else {
        panic!("expected a healthy key");
    };
    selected.fingerprint().to_string()
}

#[tokio::test(start_paused = true)]
async fn quota_recovery_reschedules_all_waiting_requests() {
    let shorter = StaticFetcher(br#"{"rolling":{"percent":95,"resetsAt":"2026-08-14T12:00:05Z"},"weekly":{"percent":0,"resetsAt":"2026-08-15T00:00:00Z"},"monthly":{"percent":0,"resetsAt":"2026-09-01T00:00:00Z"}}"#);
    for (sample, delay) in [(&HEALTHY_QUOTA, 0), (&shorter, 5)] {
        let p = pool_with_keys(&["key-a"]);
        p.report_proactive_cooldown(&fingerprint("key-a"), Duration::from_secs(120));
        let mut waiters = Vec::new();
        for _ in 0..2 {
            let mut req = p.request();
            waiters.push(tokio::spawn(async move {
                let selection = req.next().await;
                (tokio::time::Instant::now(), selection)
            }));
        }
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(1)).await;
        let expected = tokio::time::Instant::now() + Duration::from_secs(delay);
        poll_key(&p, "key-a", sample).await;
        for waiter in waiters {
            let (selected_at, selection) = waiter.await.unwrap();
            assert!(matches!(selection, AttemptResult::Selected(_)));
            assert_eq!(selected_at, expected);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn waking_for_a_used_key_preserves_the_request_wait_budget() {
    let p = pool();
    let start = tokio::time::Instant::now();
    let mut request = p.request();
    let AttemptResult::Selected(first) = request.next().await else {
        panic!("expected first key")
    };
    assert_eq!(first.fingerprint(), fingerprint("key-a"));
    for key in ["key-a", "key-b"] {
        p.report_proactive_cooldown(&fingerprint(key), Duration::from_secs(60));
    }
    let waiting = tokio::spawn(async move { request.next().await });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(20)).await;
    poll_key(&p, "key-a", &HEALTHY_QUOTA).await;

    let AttemptResult::Unavailable { retry_after } = waiting.await.unwrap() else {
        panic!("second attempt must not reuse key-a");
    };
    assert_eq!(start.elapsed(), Duration::from_secs(30));
    assert_eq!(retry_after, Duration::from_secs(30));
}

#[tokio::test(start_paused = true)]
async fn corrected_poll_releases_only_poll_derived_exhaustion() {
    use orihsus::pool::{Failure, UsageDimension};
    let pool = pool_with_keys(&["key-a"]);
    let keys = [Secret::new("key-a")];
    let clock = FixedClock("2026-08-14T12:00:00Z".parse().unwrap());
    let full = StaticFetcher(
        br#"{"usage":{"monthly":{"percent":100,"resetsAt":"2026-09-01T00:00:00Z"}}}"#,
    );
    let recovered = StaticFetcher(br#"{"usage":{"rolling":{"percent":0,"resetsAt":"2026-08-14T16:00:00Z"},"weekly":{"percent":0,"resetsAt":"2026-08-20T00:00:00Z"},"monthly":{"percent":0,"resetsAt":"2026-09-01T00:00:00Z"}}}"#);
    UsageMonitor::poll_once(&full, &clock, 95.0, &keys, &pool).await;
    assert!(!pool.has_hard_available_key());
    UsageMonitor::poll_once(&recovered, &clock, 95.0, &keys, &pool).await;
    assert!(pool.has_hard_available_key());

    let AttemptResult::Selected(selected) = pool.request().next().await else {
        panic!("expected recovered key")
    };
    pool.report_failure(
        &selected,
        Failure::UsageLimit {
            dimension: UsageDimension::Monthly,
            cooldown: Duration::from_secs(60),
        },
    );
    UsageMonitor::poll_once(&full, &clock, 95.0, &keys, &pool).await;
    UsageMonitor::poll_once(&recovered, &clock, 95.0, &keys, &pool).await;
    assert!(!pool.has_hard_available_key());
    tokio::time::advance(Duration::from_secs(60)).await;
    assert!(pool.has_hard_available_key());
}

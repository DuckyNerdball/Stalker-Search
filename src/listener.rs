use crate::engines::free::infer_category;
use crate::models::{DorkCategory, RawSearchResult};
use anyhow::{Context, Result};
use console::style;
use once_cell::sync::Lazy;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Notify};

pub const DEFAULT_COMPANION_PORT: u16 = 60067;

/// Each tab gets a public nonce. Only the paired companion can derive its credential.
/// Fragments are not included in HTTP requests to the search provider.
#[derive(Clone)]
pub struct BridgeSession {
    queries: Arc<Vec<(String, String)>>,
    key: ring::hmac::Key,
}

impl BridgeSession {
    pub fn new(queries: impl IntoIterator<Item = String>) -> Self {
        Self::with_key(queries, &crate::security::new_token())
    }

    pub fn with_key(queries: impl IntoIterator<Item = String>, key: &str) -> Self {
        Self {
            key: ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key.as_bytes()),
            queries: Arc::new(
                queries
                    .into_iter()
                    .map(|q| (crate::security::new_token(), q))
                    .collect(),
            ),
        }
    }

    pub fn google_urls(&self) -> Vec<String> {
        self.queries
            .iter()
            .map(|(token, query)| {
                let mut url = url::Url::parse("https://www.google.com/search").expect("static URL");
                url.query_pairs_mut()
                    .append_pair("q", query)
                    .append_pair("udm", "14");
                url.set_fragment(Some(&format!("stalker_token={token}")));
                url.to_string()
            })
            .collect()
    }

    fn proof(&self, nonce: &str) -> String {
        ring::hmac::sign(&self.key, nonce.as_bytes())
            .as_ref()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn query(&self, token: &str) -> Option<&str> {
        self.queries
            .iter()
            .find(|(nonce, _)| self.proof(nonce) == token)
            .map(|(_, query)| query.as_str())
    }
}

static SCAN_CANCELLED: AtomicBool = AtomicBool::new(false);
static CANCEL_NOTIFY: Lazy<Notify> = Lazy::new(Notify::new);

#[derive(Debug, Clone, Serialize, Default)]
pub struct CompanionLiveState {
    pub active: bool,
    pub stopped: bool,
    pub browser_mode: String,
    pub expected_tabs: usize,
    pub tabs_pinged: usize,
    pub tabs_completed: usize,
    pub tabs_skipped: usize,
    pub results_count: usize,
    pub human_verify_needed: bool,
    pub status_message: String,
    pub companion_connected: bool,
    pub incognito_allowed: Option<bool>,
}

static LIVE_STATE: Lazy<Mutex<CompanionLiveState>> =
    Lazy::new(|| Mutex::new(CompanionLiveState::default()));

pub fn is_scan_cancelled() -> bool {
    SCAN_CANCELLED.load(Ordering::SeqCst)
}

pub async fn wait_until_cancelled() {
    loop {
        let notified = CANCEL_NOTIFY.notified();
        if is_scan_cancelled() {
            return;
        }
        notified.await;
        if is_scan_cancelled() {
            return;
        }
    }
}

/// Drops in-flight work when Stop is requested, including requests already awaiting a response.
pub async fn cancel_on_stop<F: std::future::Future>(work: F) -> Option<F::Output> {
    tokio::select! {
        biased;
        _ = wait_until_cancelled() => None,
        result = work => Some(result),
    }
}

#[cfg(test)]
pub static TEST_SCAN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub fn request_scan_stop() {
    SCAN_CANCELLED.store(true, Ordering::SeqCst);
    if let Ok(mut st) = LIVE_STATE.lock() {
        st.stopped = true;
        st.human_verify_needed = false;
        st.status_message = "Stopping search and analyzing collected results...".to_string();
    }
    CANCEL_NOTIFY.notify_waiters();
}

static LAST_HEARTBEAT: Lazy<Mutex<Option<Instant>>> = Lazy::new(|| Mutex::new(None));
const HEARTBEAT_TTL: Duration = Duration::from_secs(8);

pub fn update_companion_heartbeat(incognito_allowed: bool) {
    *LAST_HEARTBEAT.lock().unwrap() = Some(Instant::now());
    if let Ok(mut st) = LIVE_STATE.lock() {
        st.companion_connected = true;
        st.incognito_allowed = Some(incognito_allowed);
    }
}

pub fn set_scan_live_state(active: bool, browser_mode: &str, expected_tabs: usize, message: &str) {
    if active {
        SCAN_CANCELLED.store(false, Ordering::SeqCst);
    }
    if let Ok(mut st) = LIVE_STATE.lock() {
        let prev_connected = st.companion_connected;
        let prev_incognito = st.incognito_allowed;
        *st = CompanionLiveState {
            active,
            stopped: false,
            browser_mode: browser_mode.to_string(),
            expected_tabs,
            tabs_pinged: 0,
            tabs_completed: 0,
            tabs_skipped: 0,
            results_count: 0,
            human_verify_needed: false,
            status_message: message.to_string(),
            companion_connected: prev_connected,
            incognito_allowed: prev_incognito,
        };
    }
}

pub fn mark_scan_finished() {
    if let Ok(mut st) = LIVE_STATE.lock() {
        st.active = false;
    }
}

pub fn get_scan_live_state() -> CompanionLiveState {
    let heartbeat = *LAST_HEARTBEAT.lock().unwrap();
    let mut state = LIVE_STATE.lock().map(|s| s.clone()).unwrap_or_default();
    apply_heartbeat_expiry(&mut state, heartbeat, Instant::now());
    state
}

fn apply_heartbeat_expiry(
    state: &mut CompanionLiveState,
    heartbeat: Option<Instant>,
    now: Instant,
) {
    if heartbeat.map_or(true, |last| {
        now.saturating_duration_since(last) >= HEARTBEAT_TTL
    }) {
        state.companion_connected = false;
        state.incognito_allowed = None;
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct CompanionFeedPayload {
    #[serde(default)]
    batch_id: Option<String>,
    #[serde(default)]
    query: Option<String>,
    #[serde(default)]
    results: Vec<CompanionHit>,
    #[serde(default = "default_true")]
    done: bool,
    #[serde(default)]
    diag: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CompanionStatusPayload {
    #[serde(default)]
    status: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    page: usize,
    #[serde(default)]
    hits: usize,
}

#[derive(Debug, Deserialize)]
struct CompanionHit {
    title: String,
    url: String,
    #[serde(default)]
    snippet: String,
}

enum BridgeEvent {
    Ping,
    Status(CompanionStatusPayload),
    Feed {
        query: String,
        batch_id: String,
        results: Vec<RawSearchResult>,
        count: usize,
        done: bool,
        diag: Option<String>,
    },
}

#[derive(Default)]
struct FeedTracker {
    batches: HashSet<(String, String)>,
    completed: HashSet<String>,
}

impl FeedTracker {
    fn record(&mut self, query: String, batch_id: String, done: bool) -> bool {
        if self.completed.contains(&query) || !self.batches.insert((query.clone(), batch_id)) {
            return false;
        }
        if done {
            self.completed.insert(query);
        }
        true
    }
}

/// Reads a complete HTTP/1.1 request (headers + full `Content-Length` body) from a TCP stream.
pub async fn read_full_http_request(socket: &mut TcpStream) -> Option<String> {
    const HEADER_LIMIT: usize = 16 * 1024;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    let mut expected = None;
    loop {
        let n = tokio::time::timeout_at(deadline, socket.read(&mut chunk))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if expected.is_none() {
            let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                if buf.len() > HEADER_LIMIT {
                    return None;
                }
                continue;
            };
            if end > HEADER_LIMIT {
                return None;
            }
            let header = std::str::from_utf8(&buf[..end]).ok()?;
            let limit = match header.split_whitespace().nth(1)? {
                "/stalker_feed" => 1024 * 1024,
                "/api/scan" => 64 * 1024,
                _ => 8192,
            };
            let mut length = None;
            for line in header.lines().skip(1) {
                let (name, value) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("transfer-encoding") {
                    return None;
                }
                if name.eq_ignore_ascii_case("content-length") {
                    if length.is_some() {
                        return None;
                    }
                    length = Some(value.trim().parse::<usize>().ok()?);
                }
            }
            let length = length.unwrap_or(0);
            if length > limit {
                return None;
            }
            expected = Some(end + 4 + length);
        }
        let total = expected?;
        if buf.len() >= total {
            buf.truncate(total);
            return String::from_utf8(buf).ok();
        }
    }
}

async fn write_plain_response(socket: &mut TcpStream, body: &str) {
    let resp = format!(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: text/plain\r\n\
         Connection: close\r\n\
         Content-Length: {}\r\n\r\n{}",
        body.len(),
        body
    );
    let _ = socket.write_all(resp.as_bytes()).await;
    let _ = socket.shutdown().await;
}

async fn handle_bridge_connection(
    mut socket: TcpStream,
    tx: mpsc::Sender<BridgeEvent>,
    session: BridgeSession,
) {
    let Some(raw_req) = read_full_http_request(&mut socket).await else {
        return;
    };
    let first_line = raw_req.lines().next().unwrap_or("");
    let port = socket.local_addr().map(|addr| addr.port()).unwrap_or(0);
    if !crate::security::trusted_request(&raw_req, port)
        || crate::security::header(&raw_req, "X-Stalker-Companion") != Some("1")
    {
        let _ = socket
            .write_all(crate::security::FORBIDDEN.as_bytes())
            .await;
        return;
    }

    let scan_query =
        crate::security::header(&raw_req, "X-Stalker-Scan").and_then(|token| session.query(token));
    let Some(scan_query) = scan_query else {
        let _ = socket
            .write_all(crate::security::FORBIDDEN.as_bytes())
            .await;
        return;
    };

    // Handle Health Ping (`GET /stalker_ping`)
    if first_line.starts_with("GET /stalker_ping") {
        if is_scan_cancelled() {
            write_plain_response(&mut socket, "stalker_stopped").await;
            return;
        }
        let _ = tx.send(BridgeEvent::Ping).await;
        write_plain_response(&mut socket, "stalker_pong").await;
        return;
    }

    // Handle Live Crawling / Human Verification Heartbeat (`POST /stalker_status`)
    if first_line.starts_with("POST /stalker_status") {
        if is_scan_cancelled() {
            write_plain_response(&mut socket, "stalker_stopped").await;
            return;
        }
        if let Some(body_idx) = raw_req.find("\r\n\r\n") {
            let json_body = &raw_req[body_idx + 4..];
            if let Ok(payload) = serde_json::from_str::<CompanionStatusPayload>(json_body) {
                let _ = tx.send(BridgeEvent::Status(payload)).await;
            }
        }
        write_plain_response(&mut socket, "stalker_status_ok").await;
        return;
    }

    // Handle Results Feed (`POST /stalker_feed`)
    if first_line.starts_with("POST /stalker_feed") {
        if let Some(body_idx) = raw_req.find("\r\n\r\n") {
            let json_body = &raw_req[body_idx + 4..];
            if let Ok(payload) = serde_json::from_str::<CompanionFeedPayload>(json_body) {
                if payload
                    .query
                    .as_deref()
                    .map_or(false, |query| query != scan_query)
                {
                    let _ = socket
                        .write_all(crate::security::FORBIDDEN.as_bytes())
                        .await;
                    return;
                }
                let q_label = scan_query.to_string();
                let batch_id = payload.batch_id.unwrap_or_else(|| json_body.to_string());
                let count = payload.results.len();
                let mut parsed_results = Vec::with_capacity(count);
                for hit in payload.results {
                    if !hit.url.starts_with("http://") && !hit.url.starts_with("https://") {
                        continue;
                    }
                    if hit.url.contains("google.com/") && !hit.url.contains("/goto?") {
                        continue;
                    }
                    let url_and_cite = format!("{} {}", hit.url, hit.snippet);
                    let cat =
                        infer_category(&url_and_cite, &hit.title, DorkCategory::GeneralMentions);
                    parsed_results.push(RawSearchResult {
                        title: hit.title,
                        url: hit.url,
                        snippet: hit.snippet.replace('\n', " "),
                        category: cat,
                        dork_used: format!("Companion Browser Sync ({})", q_label),
                        engine: "Browser Companion Bridge".to_string(),
                    });
                }
                let _ = tx
                    .send(BridgeEvent::Feed {
                        query: q_label,
                        batch_id,
                        results: parsed_results,
                        count,
                        done: payload.done,
                        diag: payload.diag,
                    })
                    .await;
            }
        }
        write_plain_response(&mut socket, "stalker_received_ok").await;
        return;
    }

    let resp = "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    let _ = socket.write_all(resp.as_bytes()).await;
    let _ = socket.shutdown().await;
}

/// Binds the localhost HTTP bridge synchronously so tabs never race against listener startup.
pub async fn bind_companion_listener(port: u16) -> Result<TcpListener> {
    let addr = format!("127.0.0.1:{}", port);
    TcpListener::bind(&addr)
        .await
        .with_context(|| format!("Failed to bind Companion Listener on http://{}", addr))
}

/// Runs a fully concurrent accept loop on an already-bound `TcpListener` so 10+ simultaneous
/// browser tabs never block each other or fail on stale HTTP/1.1 keep-alive connections.
pub async fn accept_companion_results(
    listener: TcpListener,
    port: u16,
    expected_batches: usize,
    timeout_secs: u64,
    session: BridgeSession,
) -> Result<Vec<RawSearchResult>> {
    println!(
        "\n{} Companion Bridge listening on {} (timeout: {}s)...",
        style("[*]").cyan().bold(),
        style(format!("http://127.0.0.1:{}", port))
            .green()
            .underlined(),
        timeout_secs
    );

    let connections = std::sync::Arc::new(tokio::sync::Semaphore::new(16));
    let (tx, mut rx) = mpsc::channel::<BridgeEvent>(32);
    let mut collected = Vec::new();
    let mut batches_received = 0usize;
    let mut feeds = FeedTracker::default();
    let mut hard_deadline = tokio::time::Instant::now() + Duration::from_secs(timeout_secs);
    let verification_limit = hard_deadline + Duration::from_secs(90);
    let mut idle_deadline = tokio::time::Instant::now() + Duration::from_secs(30);

    loop {
        if is_scan_cancelled() {
            break;
        }
        let active_deadline = hard_deadline.min(idle_deadline);
        let remaining = active_deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            break;
        }

        tokio::select! {
            _ = wait_until_cancelled() => {
                break;
            }
            _ = tokio::time::sleep(remaining) => {
                break;
            }
            accept_res = listener.accept() => {
                if let Ok((socket, _)) = accept_res {
                    let Ok(permit) = connections.clone().try_acquire_owned() else {continue;};
                    let tx_clone = tx.clone();
                    let session = session.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        handle_bridge_connection(socket, tx_clone, session).await;
                    });
                }
            }
            maybe_evt = rx.recv() => {
                let Some(evt) = maybe_evt else {
                    break;
                };
                match evt {
                    BridgeEvent::Ping => {
                        if let Ok(mut st) = LIVE_STATE.lock() {
                            st.tabs_pinged += 1;
                        }
                        idle_deadline = idle_deadline.max(
                            tokio::time::Instant::now() + Duration::from_secs(25),
                        );
                    }
                    BridgeEvent::Status(payload) => {
                        if payload.status == "human_verify_needed" {
                            hard_deadline = hard_deadline.max(
                                (tokio::time::Instant::now() + Duration::from_secs(90)).min(verification_limit),
                            );
                            idle_deadline = idle_deadline.max(
                                tokio::time::Instant::now() + Duration::from_secs(60),
                            );
                            if let Ok(mut st) = LIVE_STATE.lock() {
                                st.human_verify_needed = true;
                                st.status_message = if payload.message.is_empty() {
                                    "Google requires Human Verification in your opened browser tab."
                                        .to_string()
                                } else {
                                    payload.message
                                };
                            }
                        } else {
                            idle_deadline = idle_deadline.max(
                                tokio::time::Instant::now() + Duration::from_secs(22),
                            );
                            if let Ok(mut st) = LIVE_STATE.lock() {
                                st.human_verify_needed = false;
                                st.status_message = if !payload.message.is_empty() {
                                    payload.message
                                } else {
                                    format!(
                                        "Scanning Google Page {} ({} results so far)...",
                                        payload.page.max(1),
                                        payload.hits
                                    )
                                };
                            }
                        }
                    }
                    BridgeEvent::Feed { query, batch_id, mut results, count, done, diag } => {
                        if !feeds.record(query, batch_id, done) { continue; }
                        collected.append(&mut results);
                        if done {
                            batches_received += 1;
                            idle_deadline = idle_deadline.max(
                                tokio::time::Instant::now() + Duration::from_secs(18),
                            );
                        } else {
                            idle_deadline = idle_deadline.max(
                                tokio::time::Instant::now() + Duration::from_secs(25),
                            );
                            hard_deadline = hard_deadline.max(
                                tokio::time::Instant::now() + Duration::from_secs(40),
                            );
                        }
                        if let Ok(mut st) = LIVE_STATE.lock() {
                            st.tabs_completed = batches_received;
                            st.results_count += count;
                            if done && matches!(diag.as_deref(), Some("sign_in_required" | "verification_skipped")) {
                                st.tabs_skipped += 1;
                            }
                            if batches_received >= expected_batches {
                                st.human_verify_needed = false;
                            }
                            st.status_message = format!(
                                "Finished {}/{} Google tabs ({} skipped, {} results collected). Close any tab asking you to sign in.",
                                batches_received, expected_batches, st.tabs_skipped, st.results_count
                            );
                        }
                        let diag_suffix = match (&diag, count) {
                            (Some(d), 0) if !d.is_empty() => format!(" [{}]", crate::report::terminal(d)),
                            _ => String::new(),
                        };
                        println!(
                            "{} Companion Bridge received {} Google results from browser tab ({}/{}{})!{}",
                            style("[+]").green().bold(),
                            style(count).bold(),
                            batches_received,
                            expected_batches,
                            if done { "" } else { ", loading next page" },
                            diag_suffix
                        );

                        if batches_received >= expected_batches {
                            break;
                        }
                    }
                }
            }
        }
    }

    // Drain any already-queued feeds that arrived right before loop exit
    while let Ok(evt) = rx.try_recv() {
        if let BridgeEvent::Feed {
            query,
            batch_id,
            done,
            mut results,
            ..
        } = evt
        {
            if feeds.record(query, batch_id, done) {
                collected.append(&mut results);
            }
        }
    }

    Ok(collected)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_credentials_are_query_scoped_and_not_sent_in_search_parameters() {
        let session =
            BridgeSession::new(["Example Person".to_string(), "second query".to_string()]);
        let urls = session.google_urls();
        let first = url::Url::parse(&urls[0]).unwrap();
        assert!(!first.query().unwrap().contains("stalker_token"));
        let token = first
            .fragment()
            .unwrap()
            .strip_prefix("stalker_token=")
            .unwrap();
        assert!(session.query(token).is_none());
        assert_eq!(session.query(&session.proof(token)), Some("Example Person"));
        assert!(session.query("unknown").is_none());
        assert!(BridgeSession::new(["Example Person".to_string()])
            .query(token)
            .is_none());
    }

    #[tokio::test]
    async fn bridge_rejects_unregistered_credentials_and_mismatched_queries() {
        let session = BridgeSession::new(["owned query".to_string()]);
        let nonce = session.queries[0].0.clone();
        let token = session.proof(&nonce);
        for (credential, body) in [
            (nonce.as_str(), r#"{"query":"owned query","results":[]}"#),
            ("unknown", r#"{"query":"owned query","results":[]}"#),
            (token.as_str(), r#"{"query":"other query","results":[]}"#),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let (tx, mut rx) = mpsc::channel(32);
            let owned_session = session.clone();
            let server = tokio::spawn(async move {
                let (socket, _) = listener.accept().await.unwrap();
                handle_bridge_connection(socket, tx, owned_session).await;
            });
            let mut socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            socket.write_all(format!("POST /stalker_feed HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Stalker-Companion: 1\r\nX-Stalker-Scan: {credential}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
            let mut response = String::new();
            socket.read_to_string(&mut response).await.unwrap();
            assert!(response.starts_with("HTTP/1.1 403"));
            server.await.unwrap();
            assert!(rx.try_recv().is_err());
        }
    }

    #[test]
    fn heartbeat_expires_and_clears_private_permission() {
        let now = Instant::now();
        let mut state = CompanionLiveState {
            companion_connected: true,
            incognito_allowed: Some(true),
            ..Default::default()
        };
        apply_heartbeat_expiry(
            &mut state,
            Some(now),
            now + HEARTBEAT_TTL - Duration::from_millis(1),
        );
        assert!(state.companion_connected);
        apply_heartbeat_expiry(&mut state, Some(now), now + HEARTBEAT_TTL);
        assert!(!state.companion_connected);
        assert_eq!(state.incognito_allowed, None);
    }

    #[test]
    fn retries_and_repeated_completion_do_not_finish_other_queries() {
        let mut feeds = FeedTracker::default();
        assert!(feeds.record("first".into(), "page-1".into(), false));
        assert!(!feeds.record("first".into(), "page-1".into(), false));
        assert!(feeds.record("first".into(), "page-2".into(), true));
        assert!(!feeds.record("first".into(), "page-2".into(), true));
        assert!(!feeds.record("first".into(), "another-completion".into(), true));
        assert_eq!(feeds.completed.len(), 1);
        assert!(feeds.record("second".into(), "page-1".into(), true));
        assert_eq!(feeds.completed.len(), 2);
    }

    #[tokio::test]
    async fn stop_cancels_pending_work_and_does_not_start_later_work() {
        let _guard = TEST_SCAN_LOCK.lock().await;
        SCAN_CANCELLED.store(false, Ordering::SeqCst);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let work = tokio::spawn(cancel_on_stop(async {
            let _ = started_tx.send(());
            std::future::pending::<()>().await;
        }));
        started_rx.await.unwrap();
        request_scan_stop();
        assert!(tokio::time::timeout(Duration::from_millis(200), work)
            .await
            .unwrap()
            .unwrap()
            .is_none());
        assert!(
            cancel_on_stop(async { panic!("work must not start after Stop") })
                .await
                .is_none()
        );
        SCAN_CANCELLED.store(false, Ordering::SeqCst);
    }

    #[tokio::test]
    async fn test_concurrent_11_tabs_sync_without_drops() {
        let _guard = TEST_SCAN_LOCK.lock().await;
        SCAN_CANCELLED.store(false, Ordering::SeqCst);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let tab_count = 11usize;

        let session = BridgeSession::new((0..tab_count).map(|i| format!("q{i}")));
        let tokens: Vec<String> = session
            .queries
            .iter()
            .map(|(token, _)| session.proof(token))
            .collect();
        let server = tokio::spawn(async move {
            accept_companion_results(listener, port, tab_count, 15, session)
                .await
                .unwrap()
        });

        let mut tab_tasks = Vec::new();
        for (idx, token) in tokens.into_iter().enumerate() {
            tab_tasks.push(tokio::spawn(async move {
                // 1. Ping
                let mut s1 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                s1.write_all(format!("GET /stalker_ping HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Stalker-Companion: 1\r\nX-Stalker-Scan: {token}\r\n\r\n").as_bytes())
                    .await
                    .unwrap();
                let mut r1 = String::new();
                s1.read_to_string(&mut r1).await.unwrap();
                assert!(r1.contains("Connection: close"));
                assert!(r1.contains("stalker_pong"));

                // 2. Status
                let status_body = r#"{"status":"crawling","message":"Page 1","page":1,"hits":1}"#;
                let mut s2 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let req2 = format!(
                    "POST /stalker_status HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Stalker-Companion: 1\r\nX-Stalker-Scan: {token}\r\nContent-Length: {}\r\n\r\n{}",
                    status_body.len(),
                    status_body
                );
                s2.write_all(req2.as_bytes()).await.unwrap();
                let mut r2 = String::new();
                s2.read_to_string(&mut r2).await.unwrap();
                assert!(r2.contains("stalker_status_ok"));

                // 3. Feed
                let feed_body = format!(
                    r#"{{"query":"q{}","results":[{{"title":"Result {}","url":"https://example.com/{}","snippet":"Snippet {}"}}],"done":true}}"#,
                    idx, idx, idx, idx
                );
                let mut s3 = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
                let req3 = format!(
                    "POST /stalker_feed HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Stalker-Companion: 1\r\nX-Stalker-Scan: {token}\r\nContent-Length: {}\r\n\r\n{}",
                    feed_body.len(),
                    feed_body
                );
                s3.write_all(req3.as_bytes()).await.unwrap();
                let mut r3 = String::new();
                s3.read_to_string(&mut r3).await.unwrap();
                assert!(r3.contains("stalker_received_ok"));
            }));
        }

        for t in tab_tasks {
            t.await.unwrap();
        }
        let collected = server.await.unwrap();
        assert_eq!(collected.len(), tab_count);
    }
}

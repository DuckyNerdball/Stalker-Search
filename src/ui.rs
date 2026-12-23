use crate::analyzer::analyze_results;
use crate::cache::QueryCache;
use crate::config::AppConfig;
use crate::dorks::{generate_dorks, ScanTarget, MAX_BROWSER_DORK_TABS};
use crate::engines::build_engine;
use crate::engines::free::{run_direct_osint_sweep, run_second_stage_email_pivot};
use crate::listener::{
    accept_companion_results, bind_companion_listener, get_scan_live_state, is_scan_cancelled,
    mark_scan_finished, read_full_http_request, request_scan_stop, set_scan_live_state,
    update_companion_heartbeat, wait_until_cancelled, BridgeSession, DEFAULT_COMPANION_PORT,
};
use crate::models::{AnalyzedFinding, DorkQuery, LeakScope, RawSearchResult, RiskLevel};
use crate::{launch_desktop_app_window, open_urls_in_active_browser};
use anyhow::{Context, Result};
use console::style;
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

pub const DEFAULT_UI_PORT: u16 = 7878;

static SCAN_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct ScanGuard;
impl Drop for ScanGuard {
    fn drop(&mut self) {
        mark_scan_finished();
    }
}

static LAST_UI_POLL_MS: AtomicU64 = AtomicU64::new(0);

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

#[derive(Debug, Deserialize)]
struct CompanionHeartbeatPayload {
    #[serde(default)]
    incognito_allowed: bool,
}

#[derive(Debug, Deserialize)]
struct UiScanRequest {
    #[serde(default)]
    name: String,
    #[serde(default)]
    aliases: String,
    #[serde(default)]
    email: String,
    #[serde(default)]
    phone: String,
    #[serde(default = "default_country_code")]
    phone_country_code: String,
    #[serde(default = "default_email_scope")]
    email_scope: LeakScope,
    #[serde(default)]
    phone_scope: LeakScope,
    #[serde(default)]
    context: String,
    #[serde(default)]
    strict_context: bool,
    /// `"open_google"`, `"incognito"`, or `"none"`
    #[serde(default)]
    browser_mode: String,
    #[serde(default = "default_pages")]
    pages: usize,
    #[serde(default)]
    deep_verify: bool,
}

fn default_country_code() -> String {
    "+91".to_string()
}

fn default_email_scope() -> LeakScope {
    LeakScope::AllAssociated
}

fn default_pages() -> usize {
    3
}

#[derive(Debug, Serialize)]
struct UiScanResponse {
    target_label: String,
    engine_name: String,
    raw_hits_count: usize,
    stopped: bool,
    provider_warnings: Vec<String>,
    manual_searches: Vec<(String, String)>,
    dorks: Vec<DorkQuery>,
    findings: Vec<AnalyzedFinding>,
    summary: UiSummaryStats,
}

#[derive(Debug, Serialize)]
struct UiSummaryStats {
    total: usize,
    high_risk: usize,
    medium_risk: usize,
    low_risk: usize,
    discovered_emails: Vec<String>,
    discovered_phones: Vec<String>,
    public_calendars: Vec<String>,
    profiles: Vec<String>,
}

/// Starts the local web application interface on `http://127.0.0.1:7878` and opens it in the user's browser.
pub async fn run_ui_server(port: u16, auto_open: bool) -> Result<()> {
    let addr = format!("127.0.0.1:{}", port);
    let listener = TcpListener::bind(&addr)
        .await
        .with_context(|| format!("Failed to start UI server on http://{}", addr))?;

    let url = format!("http://{}", addr);
    println!();
    println!(
        "{}",
        style("──────────────────────────────────────────────────────────────────────────").dim()
    );
    println!(
        "  {} {}",
        style("●").white().bold(),
        style("Stalker Search — Local Privacy Scanner").white().bold()
    );
    println!(
        "  {} {}",
        style("URL      :").dim(),
        style(&url).white().bold().underlined()
    );
    println!(
        "  {} {}",
        style("Privacy  :").dim(),
        style("127.0.0.1 Loopback Only · Zero Disk History · Zero Telemetry").dim()
    );
    println!(
        "{}",
        style("──────────────────────────────────────────────────────────────────────────").dim()
    );

    if auto_open {
        launch_desktop_app_window(&url);
    }

    let connections = std::sync::Arc::new(tokio::sync::Semaphore::new(32));
    let session_token = crate::security::new_token();
    loop {
        let Ok((mut socket, _)) = listener.accept().await else {
            continue;
        };

        let Ok(permit) = connections.clone().try_acquire_owned() else {
            continue;
        };
        let session_token = session_token.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Some(raw_req) = read_full_http_request(&mut socket).await else {
                return;
            };
            let first_line = raw_req.lines().next().unwrap_or("");
            let path = first_line.split_whitespace().nth(1).unwrap_or("");
            let supplied_token = crate::security::header(&raw_req, "X-Stalker-Token");
            let beacon_token = path == "/api/ui_closed"
                && raw_req.split_once("\r\n\r\n").map(|(_, body)| body) == Some(session_token.as_str());
            let session_request = first_line == "GET /api/session HTTP/1.1"
                && crate::security::header(&raw_req, "X-Stalker-Companion") == Some("1");
            if !crate::security::trusted_request(&raw_req, port)
                || first_line.starts_with("OPTIONS ")
                || (path.starts_with("/api/") && !session_request
                    && supplied_token != Some(session_token.as_str()) && !beacon_token)
            {
                let _ = socket.write_all(crate::security::FORBIDDEN.as_bytes()).await;
                return;
            }
            if session_request {
                let body = serde_json::json!({"token": session_token}).to_string();
                let response = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}", body.len(), body);
                let _ = socket.write_all(response.as_bytes()).await;
                return;
            }


            if first_line.starts_with("GET / ") || first_line.starts_with("GET /index.html")
            {
                LAST_UI_POLL_MS.store(now_epoch_ms(), Ordering::Relaxed);
                let html = INDEX_HTML
                    .replace("__STALKER_SESSION_TOKEN__", &session_token)
                    .replace("__HAS_PAIRING_KEY__", if crate::security::pairing_key().is_ok() { "true" } else { "false" });
                let body = html.as_bytes();
                let headers = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: text/html; charset=utf-8\r\n\
                     Cache-Control: no-store, no-cache, must-revalidate\r\n\
                     X-Content-Type-Options: nosniff\r\n\
                     X-Frame-Options: DENY\r\n\
                     Referrer-Policy: no-referrer\r\n\
                     Connection: close\r\n\
                     Content-Length: {}\r\n\r\n",
                    body.len()
                );
                let _ = socket.write_all(headers.as_bytes()).await;
                let _ = socket.write_all(body).await;
            } else if path == "/api/pair" {
                // Only the dashboard may rotate the key. Never return a stored key.
                let origin = format!("http://127.0.0.1:{port}");
                if first_line != "POST /api/pair HTTP/1.1"
                    || crate::security::header(&raw_req, "Origin") != Some(origin.as_str())
                {
                    let _ = socket.write_all(crate::security::FORBIDDEN.as_bytes()).await;
                    return;
                }
                let (status, body) = pairing_response(raw_req.split_once("\r\n\r\n").map_or("", |(_, b)| b));
                let response = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len());
                let _ = socket.write_all(response.as_bytes()).await;
            } else if first_line.starts_with("GET /api/status") {
                LAST_UI_POLL_MS.store(now_epoch_ms(), Ordering::Relaxed);
                let st = get_scan_live_state();
                let json = serde_json::to_string(&st).unwrap_or_else(|_| "{}".into());
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/json\r\n\
                     Cache-Control: no-store\r\n\
                     Connection: close\r\n\
                     Content-Length: {}\r\n\r\n{}",
                    json.len(),
                    json
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            } else if first_line.starts_with("POST /api/companion_heartbeat") {
                let body_str = raw_req
                    .find("\r\n\r\n")
                    .map(|i| &raw_req[i + 4..])
                    .unwrap_or("");
                if let Ok(hb) = serde_json::from_str::<CompanionHeartbeatPayload>(body_str) {
                    update_companion_heartbeat(hb.incognito_allowed);
                }
                let resp = "HTTP/1.1 200 OK\r\n\
                            Connection: close\r\n\
                            Content-Length: 2\r\n\r\nok";
                let _ = socket.write_all(resp.as_bytes()).await;
            } else if first_line.starts_with("POST /api/quit") {
                let resp = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
                let _ = socket.write_all(resp.as_bytes()).await;
                std::process::exit(0);
            } else if first_line.starts_with("POST /api/ui_closed") {
                let closed_at = now_epoch_ms();
                let resp = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 2\r\n\r\nok";
                let _ = socket.write_all(resp.as_bytes()).await;
                tokio::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
                    let latest_poll = LAST_UI_POLL_MS.load(Ordering::Relaxed);
                    let st = get_scan_live_state();
                    if latest_poll <= closed_at && !st.active {
                        std::process::exit(0);
                    }
                });
            } else if first_line.starts_with("POST /api/stop") {
                request_scan_stop();
                let json = serde_json::json!({
                    "ok": true,
                    "stopped": true,
                    "message": "Stopping search..."
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/json\r\n\
                     Cache-Control: no-store\r\n\
                     Connection: close\r\n\
                     Content-Length: {}\r\n\r\n{}",
                    json.len(),
                    json
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            } else if first_line.starts_with("POST /api/clean") {
                let removed = QueryCache::purge_disk();
                let json = serde_json::json!({
                    "ok": true,
                    "purged_disk_cache": removed,
                    "message": "Local cache cleared."
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\n\
                     Content-Type: application/json\r\n\
                     Cache-Control: no-store\r\n\
                     Connection: close\r\n\
                     Content-Length: {}\r\n\r\n{}",
                    json.len(),
                    json
                );
                let _ = socket.write_all(resp.as_bytes()).await;
            } else if first_line.starts_with("POST /api/scan") {
                let body_str = raw_req
                    .find("\r\n\r\n")
                    .map(|i| &raw_req[i + 4..])
                    .unwrap_or("");

                match serde_json::from_str::<UiScanRequest>(body_str) {
                    Ok(req) => match execute_ui_scan(req).await {
                        Ok(scan_resp) => {
                            let json =
                                serde_json::to_string(&scan_resp).unwrap_or_else(|_| "{}".into());
                            let resp = format!(
                                "HTTP/1.1 200 OK\r\n\
                                 Content-Type: application/json\r\n\
                                 Cache-Control: no-store\r\n\
                                 Connection: close\r\n\
                                 Content-Length: {}\r\n\r\n{}",
                                json.len(),
                                json
                            );
                            let _ = socket.write_all(resp.as_bytes()).await;
                        }
                        Err(e) => {
                            let err_json =
                                serde_json::json!({ "error": e.to_string() }).to_string();
                            let resp = format!(
                                "HTTP/1.1 400 Bad Request\r\n\
                                 Content-Type: application/json\r\n\
                                 Connection: close\r\n\
                                 Content-Length: {}\r\n\r\n{}",
                                err_json.len(),
                                err_json
                            );
                            let _ = socket.write_all(resp.as_bytes()).await;
                        }
                    },
                    Err(e) => {
                        let err_json =
                            serde_json::json!({ "error": format!("Invalid request JSON: {}", e) })
                                .to_string();
                        let resp = format!(
                            "HTTP/1.1 400 Bad Request\r\n\
                             Content-Type: application/json\r\n\
                             Connection: close\r\n\
                             Content-Length: {}\r\n\r\n{}",
                            err_json.len(),
                            err_json
                        );
                        let _ = socket.write_all(resp.as_bytes()).await;
                    }
                }
            } else {
                let resp = "HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
                let _ = socket.write_all(resp.as_bytes()).await;
            }
            let _ = socket.shutdown().await;
        });
    }
}

fn split_csv(input: &str) -> Vec<String> {
    input
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

async fn execute_ui_scan(req: UiScanRequest) -> Result<UiScanResponse> {
    let (result, warnings) = crate::engines::providers::collect(execute_ui_scan_inner(req)).await;
    result.map(|mut report| {
        report.provider_warnings.extend(warnings);
        report
    })
}

async fn execute_ui_scan_inner(req: UiScanRequest) -> Result<UiScanResponse> {
    let _scan_lock = SCAN_LOCK
        .try_lock()
        .map_err(|_| anyhow::anyhow!("A scan is already running."))?;
    let full_name = req.name.trim().to_string();
    let aliases = split_csv(&req.aliases);
    let emails = split_csv(&req.email);
    let phones = split_csv(&req.phone);
    let context_keywords = split_csv(&req.context);

    if full_name.is_empty() && emails.is_empty() && phones.is_empty() {
        anyhow::bail!(
            "Please enter at least one of Name, Email, or Phone Number to start a search."
        );
    }

    let target = ScanTarget {
        full_name,
        aliases,
        usernames: Vec::new(),
        context_keywords,
        emails,
        phones,
        phone_country_code: req.phone_country_code,
        email_scope: req.email_scope,
        phone_scope: req.phone_scope,
        auto_handles: true,
        strict_context: req.strict_context,
    };

    let cfg = AppConfig::load()?;
    let search_engine = build_engine(cfg.default_engine, &cfg, None)?;
    target.validate()?;
    let dorks = generate_dorks(&target);
    let effective_max = req.pages.clamp(1, 10) * 10;

    let open_google = req.browser_mode == "open_google";
    let incognito = req.browser_mode == "incognito";
    let expected_tabs = if open_google || incognito {
        dorks.len().min(MAX_BROWSER_DORK_TABS)
    } else {
        0
    };

    let companion_listener = if open_google || incognito {
        Some(bind_companion_listener(DEFAULT_COMPANION_PORT).await?)
    } else {
        None
    };

    set_scan_live_state(
        true,
        &req.browser_mode,
        expected_tabs,
        if open_google {
            "Opening Google tabs. Close any tab asking you to sign in. Other tabs can continue."
        } else if incognito {
            "Opening Google tabs. Close any tab asking you to sign in. Other tabs can continue."
        } else {
            "Scanning public sources and web dorks in background..."
        },
    );

    let _scan_guard = ScanGuard;
    let queries = dorks
        .iter()
        .take(MAX_BROWSER_DORK_TABS)
        .map(|d| d.query.clone());
    let session = if companion_listener.is_some() {
        BridgeSession::with_key(queries, &crate::security::pairing_key()?)
    } else {
        BridgeSession::new(queries)
    };
    let google_urls = session.google_urls();
    let companion_task = if let Some(listener) = companion_listener {
        Some(tokio::spawn(async move {
            accept_companion_results(listener, DEFAULT_COMPANION_PORT, expected_tabs, 120, session)
                .await
                .unwrap_or_default()
        }))
    } else {
        None
    };

    if open_google || incognito {
        open_urls_in_active_browser(&google_urls, incognito);
    }

    let mut all_raw_results: Vec<RawSearchResult> = Vec::new();

    // Run Public APIs, background search dorks, and Browser Companion sync concurrently for maximum speed
    let bg_max = if open_google || incognito {
        10
    } else {
        effective_max
    };
    // The provider collector handles Stop and returns its completed results.
    let osint_fut = run_direct_osint_sweep(&target, search_engine.as_ref());
    let dork_fut = async {
        let mut hits_out = Vec::new();
        for dork in &dorks {
            if is_scan_cancelled() {
                break;
            }
            let search_res = tokio::select! {
                res = search_engine.search(dork, bg_max) => Some(res),
                _ = wait_until_cancelled() => None,
            };
            match search_res {
                Some(Ok(mut hits)) => hits_out.append(&mut hits),
                Some(Err(err)) => {
                    if err.to_string().contains("HUMAN_VERIFICATION_REQUIRED") {
                        break;
                    }
                }
                None => break,
            }
        }
        hits_out
    };
    let companion_fut = async {
        if let Some(handle) = companion_task {
            handle.await.unwrap_or_default()
        } else {
            Vec::new()
        }
    };

    let (mut osint_hits, mut dork_hits, mut companion_hits) =
        tokio::join!(osint_fut, dork_fut, companion_fut);
    all_raw_results.append(&mut osint_hits);
    all_raw_results.append(&mut dork_hits);
    all_raw_results.append(&mut companion_hits);

    let was_stopped = is_scan_cancelled();

    // 4. Stage-2 Email Pivot (Public Google Calendar .ics, Gravatar, OpenPGP)
    if !was_stopped {
        let mut stage2_hits = run_second_stage_email_pivot(&all_raw_results, &target).await;
        all_raw_results.append(&mut stage2_hits);
    }

    let raw_hits_count = all_raw_results.len();
    let findings = analyze_results(all_raw_results, &target, req.deep_verify).await;
    let was_stopped = is_scan_cancelled();
    mark_scan_finished();

    let high_risk = findings
        .iter()
        .filter(|f| f.risk_level == RiskLevel::High)
        .count();
    let medium_risk = findings
        .iter()
        .filter(|f| f.risk_level == RiskLevel::Medium)
        .count();
    let low_risk = findings
        .iter()
        .filter(|f| f.risk_level == RiskLevel::Low)
        .count();

    let mut discovered_emails = Vec::new();
    let mut discovered_phones = Vec::new();
    let mut public_calendars = Vec::new();
    let mut profiles = Vec::new();

    for f in &findings {
        for leak in &f.pii_leaks {
            match leak {
                crate::models::PiiLeakType::Email(e) => {
                    if !discovered_emails.contains(e) {
                        discovered_emails.push(e.clone());
                    }
                }
                crate::models::PiiLeakType::Phone(p) => {
                    if !discovered_phones.contains(p) {
                        discovered_phones.push(p.clone());
                    }
                }
                _ => {}
            }
        }
        if f.domain.contains("calendar.google.com") && !public_calendars.contains(&f.url) {
            public_calendars.push(f.url.clone());
        }
        if (f.domain.contains("github.com")
            || f.domain.contains("linkedin.com")
            || f.domain.contains("instagram.com")
            || f.domain.contains("reddit.com")
            || f.domain.contains("gravatar.com")
            || f.domain == "bsky.app"
            || f.domain.contains("orcid.org")
            || f.domain.contains("researchgate.net"))
            && profiles.len() < 12
            && !profiles.contains(&f.url)
        {
            profiles.push(f.url.clone());
        }
    }

    let mut manual_searches = Vec::new();
    if !was_stopped {
        use crate::engines::providers::failed;
        if failed("api.datacite.org") {
            if let Some(query) = crate::engines::public_sources::datacite_query(&target) {
                manual_searches.push(("DataCite".to_owned(), query));
            }
        }
        if failed("html.duckduckgo.com") {
            for dork in &dorks {
                manual_searches.push(("DuckDuckGo".to_owned(), dork.query.clone()));
            }
        }
        if failed("www.reddit.com") {
            let mut queries = std::collections::BTreeSet::new();
            if !target.exact_name_variants().is_empty() {
                queries.insert(target.strict_name_clause());
            }
            for value in target.emails.iter().chain(&target.phones) {
                queries.insert(format!("\"{}\"", value.trim()));
            }
            manual_searches.extend(queries.into_iter().map(|q| ("Reddit".to_owned(), q)));
        }
    }

    Ok(UiScanResponse {
        manual_searches,
        target_label: target.display_label(),
        engine_name: search_engine.name().to_string(),
        raw_hits_count,
        stopped: was_stopped,
        provider_warnings: if expected_tabs > 0 {
            let mut coverage = crate::dorks::browser_coverage(&dorks);
            let state = get_scan_live_state();
            let incomplete = expected_tabs.saturating_sub(state.tabs_completed) + state.tabs_skipped;
            if incomplete > 0 {
                coverage.push(format!(
                    "Google results may be incomplete. {incomplete} of {expected_tabs} tabs were skipped or did not finish. You can close any sign in prompt."
                ));
            }
            coverage
        } else {
            Vec::new()
        },
        dorks,
        findings,
        summary: UiSummaryStats {
            total: high_risk + medium_risk + low_risk,
            high_risk,
            medium_risk,
            low_risk,
            discovered_emails,
            discovered_phones,
            public_calendars,
            profiles,
        },
    })
}

fn pairing_response(action: &str) -> (&'static str, String) {
    use serde_json::json;
    let Ok(_guard) = SCAN_LOCK.try_lock() else {
        return (
            "409 Conflict",
            json!({"error":"Finish the current scan first."}).to_string(),
        );
    };
    if action != "replace" && (action != "create" || crate::security::pairing_key().is_ok()) {
        return (
            "409 Conflict",
            json!({"error":"Reload the dashboard before replacing a code."}).to_string(),
        );
    }
    match crate::security::generate_pairing_key() {
        Ok(code) => ("200 OK", json!({"code":code}).to_string()),
        Err(_) => ("500 Internal Server Error", json!({"error":"Could not save the code. Check your settings folder permissions."}).to_string()),
    }
}

const INDEX_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="stalker-session-token" content="__STALKER_SESSION_TOKEN__">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Stalker Search</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #000000;
      --surface: #050505;
      --surface-elevated: #0a0a0a;
      --border: #1c1c1c;
      --border-strong: #2e2e2e;
      --border-focus: #ffffff;
      --text: #fafafa;
      --text-muted: #737373;
      --danger: #ef4444;
      --danger-bg: #160708;
      --warning: #eab308;
      --warning-bg: #141004;
      --success: #22c55e;
      --success-bg: #05140b;
      --radius: 8px;
    }

    * {
      box-sizing: border-box;
    }

    body {
      margin: 0;
      padding: 0;
      background-color: var(--bg);
      color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Inter", "Segoe UI", Roboto, sans-serif;
      font-size: 14px;
      line-height: 1.5;
      -webkit-font-smoothing: antialiased;
    }

    .visually-hidden:where(:not(:focus-within, :active)) {
      position: absolute !important;
      clip-path: inset(50%) !important;
      overflow: hidden !important;
      width: 1px !important;
      height: 1px !important;
      margin: -1px !important;
      padding: 0 !important;
      border: 0 !important;
      white-space: nowrap !important;
    }

    header {
      border-block-end: 1px solid var(--border);
      padding: 1rem 1.5rem;
      background: #000000;
    }

    .header-inner {
      max-width: 980px;
      margin: 0 auto;
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 0.65rem;
    }

    .brand-dot {
      width: 10px;
      height: 10px;
      border-radius: 50%;
      background: #ffffff;
    }

    .brand h1 {
      font-size: 1rem;
      font-weight: 600;
      letter-spacing: -0.02em;
      margin: 0;
    }

    .brand span {
      color: var(--text-muted);
      font-size: 0.82rem;
      font-weight: 400;
    }

    .header-actions {
      flex-wrap: wrap;
      display: flex;
      align-items: center;
      gap: 0.65rem;
    }

    .privacy-pill {
      color: var(--text-muted);
      border: 1px solid var(--border);
      padding: 0.28rem 0.65rem;
      border-radius: 999px;
      font-size: 0.75rem;
    }

    main {
      max-width: 980px;
      margin: 2rem auto;
      padding: 0 1.5rem 4rem;
    }

    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 1.5rem;
      margin-block-end: 1.5rem;
    }

    fieldset {
      border: none;
      padding: 0;
      margin: 0 0 1.5rem 0;
    }

    legend {
      font-weight: 600;
      font-size: 0.85rem;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-muted);
      margin-block-end: 0.85rem;
      padding: 0;
    }

    .sub-note {
      font-size: 0.82rem;
      color: var(--text-muted);
      margin-block-start: -0.5rem;
      margin-block-end: 1.15rem;
    }

    .form-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(320px, 1fr));
      gap: 1.15rem;
    }

    .phone-row {
      display: flex;
      gap: 0.45rem;
      width: 100%;
    }

    .cc-select {
      width: 126px !important;
      flex-shrink: 0;
      padding-inline: 0.55rem !important;
      font-size: 0.86rem !important;
    }

    .cc-custom-input {
      width: 78px !important;
      flex-shrink: 0;
      padding-inline: 0.5rem !important;
      font-size: 0.86rem !important;
    }

    [hidden] {
      display: none !important;
    }

    .scope-select {
      margin-block-start: 0.25rem;
      min-height: 36px !important;
      padding: 0.35rem 0.65rem !important;
      font-size: 0.78rem !important;
      color: #d4d4d4 !important;
      background: #050505 !important;
      border-color: #242424 !important;
    }

    .field {
      display: flex;
      flex-direction: column;
      align-items: flex-start;
      gap: 0.25rem;
    }

    label {
      font-weight: 500;
      font-size: 0.85rem;
      color: #e5e5e5;
    }

    .hint {
      display: block;
      color: var(--text-muted);
      font-size: 0.76rem;
    }

    input[type="text"],
    input[type="email"],
    input[type="tel"],
    input[type="search"],
    select {
      width: 100%;
      font: inherit;
      font-size: max(1rem, 14px);
      padding: 0.6rem 0.75rem;
      min-height: 44px;
      background: #000000;
      color: var(--text);
      border: 1px solid var(--border-strong);
      border-radius: 6px;
      transition: border-color 0.15s ease;
    }

    input:hover,
    select:hover {
      border-color: #404040;
    }

    input:focus-visible,
    select:focus-visible,
    button:focus-visible {
      outline: 2px solid var(--border-focus);
      outline-offset: 1px;
    }

    .error-msg {
      display: none;
      color: #f87171;
      font-size: 0.78rem;
      margin-block-start: 0.2rem;
    }

    :is(:user-invalid, .user-invalid-fallback) {
      border-color: var(--danger) !important;
      background-color: var(--danger-bg) !important;
    }

    :is(:user-invalid, .user-invalid-fallback) + .error-msg {
      display: block;
    }

    .identity-alert {
      display: none;
      background: var(--danger-bg);
      border: 1px solid var(--danger);
      color: #fca5a5;
      padding: 0.75rem 1rem;
      border-radius: 6px;
      margin-block-end: 1.25rem;
      font-size: 0.85rem;
    }

    .identity-alert.visible {
      display: block;
    }

    .divider {
      height: 1px;
      background: var(--border);
      margin: 1.5rem 0;
    }

    .radio-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
      gap: 0.75rem;
    }

    .radio-card {
      display: flex;
      align-items: flex-start;
      gap: 0.65rem;
      background: #000000;
      border: 1px solid var(--border-strong);
      border-radius: 6px;
      padding: 0.85rem 0.95rem;
      cursor: pointer;
      transition: border-color 0.15s ease;
    }

    .radio-card:hover {
      border-color: #525252;
    }

    .radio-card:has(input:checked) {
      border-color: #ffffff;
      background: #0a0a0a;
    }

    .radio-card input[type="radio"] {
      accent-color: #ffffff;
      width: 1rem;
      height: 1rem;
      margin-block-start: 0.18rem;
      flex-shrink: 0;
    }

    .radio-card label {
      cursor: pointer;
      display: block;
    }

    .radio-title {
      display: block;
      font-weight: 600;
      font-size: 0.88rem;
      color: var(--text);
    }

    .radio-sub {
      display: block;
      font-size: 0.76rem;
      color: var(--text-muted);
      font-weight: 400;
      margin-block-start: 0.15rem;
    }

    .options-bar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 1rem;
      margin-block-start: 1.15rem;
    }

    .checkbox-group {
      display: flex;
      flex-wrap: wrap;
      gap: 1.25rem;
    }

    .checkbox-item {
      display: inline-flex;
      align-items: center;
      gap: 0.45rem;
    }

    .checkbox-item input[type="checkbox"] {
      accent-color: #ffffff;
      width: 1rem;
      height: 1rem;
    }

    .checkbox-item label {
      font-size: 0.82rem;
      color: #a3a3a3;
      cursor: pointer;
    }

    .submit-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 0.75rem;
      margin-block-start: 1.5rem;
      padding-block-start: 1.25rem;
      border-block-start: 1px solid var(--border);
    }

    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 0.4rem;
      font: inherit;
      font-weight: 600;
      font-size: 0.88rem;
      min-height: 42px;
      padding: 0.55rem 1.25rem;
      border-radius: 6px;
      border: 1px solid transparent;
      cursor: pointer;
      transition: background-color 0.15s ease, border-color 0.15s ease, opacity 0.15s ease;
    }

    .btn-primary {
      background: #ffffff;
      color: #000000;
    }

    .btn-primary:hover:not(:disabled) {
      background: #e5e5e5;
    }

    .btn-primary:disabled {
      opacity: 0.5;
      cursor: wait;
    }

    .btn-ghost {
      background: transparent;
      color: #a3a3a3;
      border: 1px solid var(--border-strong);
      font-size: 0.8rem;
      min-height: 36px;
      padding: 0.35rem 0.85rem;
    }

    .btn-ghost:hover {
      color: #ffffff;
      border-color: #525252;
    }

    .btn-danger {
      background: #160708;
      color: #f87171;
      border: 1px solid #991b1b;
    }

    .btn-danger:hover:not(:disabled) {
      background: #260b0d;
      color: #fca5a5;
      border-color: #ef4444;
    }

    .btn-danger:disabled {
      opacity: 0.55;
      cursor: wait;
    }

    .status-bar {
      display: none;
      align-items: center;
      gap: 0.75rem;
      padding: 0.9rem 1.15rem;
      background: #050505;
      border: 1px solid var(--border-strong);
      border-radius: 6px;
      margin-block-end: 1.5rem;
      color: #d4d4d4;
      font-size: 0.85rem;
    }

    .status-bar.active {
      display: flex;
    }

    .precaution-note {
      background: #000000;
      border: 1px solid var(--border-strong);
      border-inline-start: 3px solid #737373;
      border-radius: 6px;
      padding: 0.7rem 0.95rem;
      margin-block-start: 0.9rem;
      font-size: 0.8rem;
      color: #a3a3a3;
    }

    .precaution-note strong {
      color: #fafafa;
    }

    .verify-alert {
      display: none;
      background: #140f02;
      border: 1.5px solid #f59e0b;
      color: #fde68a;
      padding: 1rem 1.15rem;
      border-radius: 6px;
      margin-block-end: 1.25rem;
      font-size: 0.88rem;
      line-height: 1.5;
    }

    .verify-alert.active {
      display: block;
    }

    .verify-alert strong {
      display: block;
      color: #fbbf24;
      font-size: 0.95rem;
      margin-block-end: 0.25rem;
    }

    .spinner {
      width: 16px;
      height: 16px;
      border: 2px solid #262626;
      border-top-color: #ffffff;
      border-radius: 50%;
      animation: spin 0.75s linear infinite;
      flex-shrink: 0;
    }

    @keyframes spin {
      to { transform: rotate(360deg); }
    }

    .stats-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(160px, 1fr));
      gap: 0.75rem;
      margin-block-end: 1.25rem;
    }

    .stat-box {
      background: #000000;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.85rem 1rem;
    }

    .stat-label {
      font-size: 0.74rem;
      color: var(--text-muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
    }

    .stat-value {
      font-size: 1.5rem;
      font-weight: 700;
      margin-block-start: 0.15rem;
    }

    .footprint-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 0.75rem;
      margin-block-end: 1.25rem;
    }

    .footprint-panel {
      background: #000000;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 0.85rem 1rem;
    }

    .footprint-panel h3 {
      margin: 0 0 0.45rem 0;
      font-size: 0.76rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-muted);
    }

    .tag-list {
      display: flex;
      flex-wrap: wrap;
      gap: 0.35rem;
      margin: 0;
      padding: 0;
      list-style: none;
    }

    .tag {
      background: #0a0a0a;
      border: 1px solid var(--border-strong);
      padding: 0.15rem 0.5rem;
      border-radius: 4px;
      font-size: 0.76rem;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      word-break: break-all;
    }

    .table-toolbar {
      display: flex;
      flex-wrap: wrap;
      align-items: center;
      justify-content: space-between;
      gap: 0.75rem;
      margin-block-end: 0.85rem;
    }

    .filter-pills {
      display: flex;
      flex-wrap: wrap;
      gap: 0.4rem;
    }

    .pill-btn {
      background: #000000;
      color: var(--text-muted);
      border: 1px solid var(--border-strong);
      padding: 0.3rem 0.75rem;
      border-radius: 999px;
      font-size: 0.78rem;
      font-weight: 500;
      cursor: pointer;
    }

    .pill-btn[aria-pressed="true"] {
      background: #ffffff;
      color: #000000;
      border-color: #ffffff;
    }

    .table-wrap {
      overflow-x: auto;
      border: 1px solid var(--border);
      border-radius: 6px;
      background: #000000;
    }

    table {
      width: 100%;
      border-collapse: collapse;
      text-align: left;
      font-size: 0.84rem;
    }

    th, td {
      padding: 0.75rem 0.9rem;
      border-block-end: 1px solid var(--border);
      vertical-align: top;
    }

    th {
      background: #050505;
      font-weight: 600;
      font-size: 0.72rem;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-muted);
    }

    tr:hover td {
      background: #050505;
    }

    .badge {
      display: inline-block;
      padding: 0.15rem 0.45rem;
      border-radius: 4px;
      font-weight: 600;
      font-size: 0.7rem;
      letter-spacing: 0.03em;
    }

    .badge-high {
      background: var(--danger-bg);
      color: #f87171;
      border: 1px solid #7f1d1d;
    }

    .badge-medium {
      background: var(--warning-bg);
      color: #facc15;
      border: 1px solid #713f12;
    }

    .badge-low {
      background: var(--success-bg);
      color: #4ade80;
      border: 1px solid #14532d;
    }

    a {
      color: #ffffff;
      text-decoration: underline;
      text-decoration-color: #525252;
      text-underline-offset: 3px;
    }

    a:hover {
      text-decoration-color: #ffffff;
    }

    .snippet-text {
      color: var(--text-muted);
      font-size: 0.78rem;
      margin-block-start: 0.25rem;
      max-width: 500px;
    }

    .remediation-box {
      font-size: 0.78rem;
      color: #a3a3a3;
      max-width: 280px;
    }
    #pair-dialog {
      width: min(490px, 94vw); padding: 1.6rem; border-radius: 14px;
      color: var(--text); background: var(--surface-elevated); border: 1px solid var(--border-strong);
    }
    #pair-dialog::backdrop { background: rgba(0,0,0,.78); }
    #pair-dialog h2 { margin: 0; font-size: 1.3rem; }
    #pair-dialog p, #pair-dialog li { color: #ccc; margin: .85rem 0; }
    #pair-dialog ol { padding-left: 1.2rem; }
    #pair-dialog a { color: white; text-underline-offset: 3px; }
    #pair-dialog footer { display:flex; flex-wrap:wrap; gap:.5rem; margin-top:1rem; }
    #pair-code { width:100%; padding:.6rem; font: 14px monospace; resize:none; }
    #pair-message { color: #ddd; }
  </style>
</head>
<body>
  <header>
    <div class="header-inner">
      <div class="brand">
        <span class="brand-dot" aria-hidden="true"></span>
        <h1>Stalker Search</h1>
        <span>Open-Source Digital Footprint Scanner</span>
      </div>
      <div class="header-actions">
        <span id="companion-pill" class="privacy-pill">127.0.0.1 Local</span>
        <button type="button" id="pair-open" class="btn btn-ghost">Pair Firefox</button>
        <button type="button" id="purge-btn" class="btn btn-ghost">
          Clear Cache
        </button>
        <button type="button" id="quit-btn" class="btn btn-ghost">
          Exit App
        </button>
      </div>
    </div>
  </header>

  <dialog id="pair-dialog" aria-labelledby="pair-title">
    <h2 id="pair-title">Pair Firefox for Google scans</h2>
    <p id="pair-info"></p>
    <ol>
      <li><a href="https://addons.mozilla.org/en-US/firefox/addon/stalker-search-companion/" target="_blank" rel="noopener noreferrer">Get Companion 1.4.6</a> in Firefox. If this opens in another browser, copy the link into Firefox.</li>
      <li>Generate and copy your private code below. Keep it private.</li>
      <li>In Firefox, open Extensions → Stalker Search Companion. Paste the code and select <strong>Save code</strong>.</li>
    </ol>
    <div id="pair-result" hidden>
      <textarea id="pair-code" aria-label="Private pairing code" rows="2" readonly autocomplete="off" spellcheck="false"></textarea>
      <button class="btn btn-primary" id="pair-copy">Copy code</button>
    </div>
    <div id="pair-message" role="status"></div>
    <footer>
      <button class="btn btn-primary" id="pair-generate">Generate code</button>
      <button class="btn btn-ghost" id="pair-close">Skip for now</button>
    </footer>
  </dialog>
  <main>
    <section class="card" aria-labelledby="search-heading">
      <h2 id="search-heading" class="visually-hidden">Search Parameters</h2>
      <search>
        <form id="scan-form" action="/api/scan" method="POST" novalidate>
          <div id="identity-required-error" class="identity-alert" role="alert">
            Please enter at least one of Name, Email, or Phone Number to search.
          </div>

          <fieldset>
            <legend>Identity &amp; Context</legend>
            <p class="sub-note">Enter any combination of <strong>Name</strong>, <strong>Email / Gmail</strong>, or <strong>Phone Number</strong> — each identifier is searched separately with targeted Google dorks and public APIs.</p>

            <div class="form-grid">
              <div class="field">
                <label for="full-name">Name</label>
                <span id="name-hint" class="hint">Checks "First Last" &amp; "Last First"</span>
                <input
                  type="text"
                  id="full-name"
                  name="name"
                  autocomplete="off"
                  autocorrect="off"
                  spellcheck="false"
                  enterkeyhint="next"
                  aria-describedby="name-hint"
                >
              </div>

              <div class="field">
                <label for="context">Context</label>
                <span id="context-hint" class="hint">College, city, or company (comma-separated)</span>
                <input
                  type="text"
                  id="context"
                  name="context"
                  autocomplete="off"
                  autocorrect="off"
                  spellcheck="false"
                  enterkeyhint="next"
                  aria-describedby="context-hint"
                >
              </div>

              <div class="field">
                <label for="email">Email / Gmail</label>
                <span id="email-hint" class="hint">Searched separately across web, files &amp; APIs</span>
                <input
                  type="email"
                  id="email"
                  name="email"
                  autocomplete="off"
                  autocorrect="off"
                  autocapitalize="none"
                  spellcheck="false"
                  enterkeyhint="next"
                  aria-describedby="email-hint"
                  data-error="email-error"
                >
                <select id="email-scope" name="email_scope" class="scope-select" aria-label="Email and Gmail leak search scope">
                  <option value="all_associated" selected>Find all Gmail &amp; email leaks associated with Name</option>
                  <option value="target_only">Only search instances where entered Gmail / email is leaked</option>
                </select>
                <div id="email-error" class="error-msg">
                  <span role="img" aria-label="Error">Error:</span> Enter a valid email address.
                </div>
              </div>

              <div class="field">
                <label for="phone">Phone Number</label>
                <span id="phone-hint" class="hint">Searches both with (+91) &amp; without country code</span>
                <div class="phone-row">
                  <select id="phone-cc" name="phone_country_code" class="cc-select" aria-label="Phone country code">
                    <option value="none">No CC</option>
                    <option value="custom">Custom (+...)</option>
                    <option value="+91" selected>+91 (IN)</option>
                    <option value="+1">+1 (US/CA)</option>
                    <option value="+44">+44 (UK)</option>
                    <option value="+61">+61 (AU)</option>
                    <option value="+49">+49 (DE)</option>
                    <option value="+33">+33 (FR)</option>
                    <option value="+971">+971 (UAE)</option>
                    <option value="+65">+65 (SG)</option>
                    <option value="+81">+81 (JP)</option>
                    <option value="+86">+86 (CN)</option>
                    <option value="+55">+55 (BR)</option>
                    <option value="+7">+7 (RU)</option>
                    <option value="+39">+39 (IT)</option>
                    <option value="+34">+34 (ES)</option>
                    <option value="+31">+31 (NL)</option>
                    <option value="+41">+41 (CH)</option>
                    <option value="+46">+46 (SE)</option>
                    <option value="+60">+60 (MY)</option>
                    <option value="+62">+62 (ID)</option>
                    <option value="+63">+63 (PH)</option>
                    <option value="+92">+92 (PK)</option>
                    <option value="+880">+880 (BD)</option>
                    <option value="+94">+94 (LK)</option>
                    <option value="+977">+977 (NP)</option>
                    <option value="+27">+27 (ZA)</option>
                    <option value="+234">+234 (NG)</option>
                  </select>
                  <input
                    type="text"
                    id="phone-cc-custom"
                    class="cc-custom-input"
                    placeholder="+353"
                    maxlength="6"
                    inputmode="tel"
                    autocomplete="off"
                    autocorrect="off"
                    spellcheck="false"
                    aria-label="Custom country code"
                    hidden
                  >
                  <input
                    type="tel"
                    id="phone"
                    name="phone"
                    autocomplete="off"
                    autocorrect="off"
                    spellcheck="false"
                    enterkeyhint="done"
                    aria-describedby="phone-hint"
                  >
                </div>
                <select id="phone-scope" name="phone_scope" class="scope-select" aria-label="Phone number leak search scope">
                  <option value="target_only" selected>Only check if entered phone is leaked (skip other numbers)</option>
                  <option value="all_associated">Find entered phone + other phone numbers for Name</option>
                </select>
              </div>
            </div>
          </fieldset>

          <div class="divider"></div>

          <fieldset>
            <legend>Search Mode</legend>
            <div class="radio-grid">
              <div class="radio-card">
                <input type="radio" id="mode-open-google" name="browser_mode" value="open_google" checked>
                <label for="mode-open-google">
                  <span class="radio-title">Open Google Search (Faster)</span>
                  <span class="radio-sub">Uses your active browser window to avoid CAPTCHAs and scans all Google result pages.</span>
                </label>
              </div>

              <div class="radio-card">
                <input type="radio" id="mode-incognito" name="browser_mode" value="incognito">
                <label for="mode-incognito">
                  <span class="radio-title">Incognito Search (Private)</span>
                  <span class="radio-sub">Launches Google searches in a Private / Incognito browser window with zero local history.</span>
                </label>
              </div>

              <div class="radio-card">
                <input type="radio" id="mode-background" name="browser_mode" value="none">
                <label for="mode-background">
                  <span class="radio-title">Background APIs Only</span>
                  <span class="radio-sub">Queries public profiles, code, research, news, and calendar sources without opening tabs.</span>
                </label>
              </div>
            </div>

            <div id="precaution-note" class="precaution-note">
              <strong>Precaution:</strong> If Google asks you to sign in, close that tab. You can skip verification without entering account details. Leave other tabs open to sync.
            </div>

            <div class="options-bar">
              <div class="checkbox-group">
                <div class="checkbox-item">
                  <input type="checkbox" id="strict-context" name="strict_context">
                  <label for="strict-context">Strict Context Match Only</label>
                </div>

                <div class="checkbox-item">
                  <input type="checkbox" id="deep-verify" name="deep_verify">
                  <label for="deep-verify">Only show matches confirmed on live pages</label>
                </div>
              </div>

              <div style="display:flex;align-items:center;gap:0.5rem;">
                <label for="pages" style="font-size:0.8rem;color:var(--text-muted);">Pages:</label>
                <select id="pages" name="pages" style="width:auto;min-height:34px;padding:0.25rem 0.6rem;font-size:0.8rem;">
                  <option value="3">3 Pages</option>
                  <option value="5">5 Pages</option>
                  <option value="10" selected>All Pages (Up to 10)</option>
                </select>
              </div>
            </div>
          </fieldset>

          <div class="submit-row">
            <button type="reset" id="reset-btn" class="btn btn-ghost">
              Reset
            </button>
            <div style="display:flex;align-items:center;gap:0.65rem;">
              <button type="button" id="stop-btn" class="btn btn-danger" hidden>
                Stop Search
              </button>
              <button type="submit" id="submit-btn" class="btn btn-primary">
                Search Footprint
              </button>
            </div>
          </div>
        </form>
      </search>
    </section>

    <div id="verify-alert" class="verify-alert" role="alert">
      <strong id="verify-alert-title">Human Verification Needed in Incognito Window</strong>
      <span id="verify-alert-body">If Google asks you to sign in, close that tab. You can skip verification without entering account details. Leave other tabs open to sync.</span>
    </div>

    <div id="status-bar" class="status-bar" role="status" aria-live="polite" style="justify-content:space-between;">
      <div style="display:flex;align-items:center;gap:0.75rem;">
        <div class="spinner" aria-hidden="true"></div>
        <span id="status-text">Scanning public datasets and syncing multi-page Google results...</span>
      </div>
      <button type="button" id="status-stop-btn" class="btn btn-danger" style="min-height:34px;padding:0.3rem 0.85rem;font-size:0.78rem;flex-shrink:0;">
        Stop Search
      </button>
    </div>

    <section id="results-section" class="card" hidden aria-labelledby="results-heading">
      <div class="table-toolbar">
        <div>
          <h2 id="results-heading" style="margin:0;font-size:1rem;font-weight:600;">Results</h2>
          <p id="results-subtitle" style="margin:0.15rem 0 0;font-size:0.78rem;color:var(--text-muted);"></p>
        </div>
        <div style="display:flex;gap:0.5rem;flex-wrap:wrap;">
          <button type="button" id="export-md-btn" class="btn btn-ghost">Export Markdown</button>
          <button type="button" id="export-json-btn" class="btn btn-ghost">Export JSON</button>
        </div>
      </div>

      <div id="provider-warnings" hidden role="status">
        <p><strong>Some sources could not be checked. Results may be incomplete.</strong></p>
        <ul id="provider-warning-list"></ul>
        <details id="manual-searches" hidden>
          <summary>Check unavailable sources manually</summary>
          <p>Each button sends the displayed query to that site in a new tab. Results stay in that tab.</p>
          <ul id="manual-search-list"></ul>
        </details>
      </div>

      <div class="stats-grid">
        <div class="stat-box">
          <div class="stat-label">Total References</div>
          <div class="stat-value" id="stat-total">0</div>
        </div>
        <div class="stat-box">
          <div class="stat-label">High Risk</div>
          <div class="stat-value" id="stat-high" style="color:#f87171;">0</div>
        </div>
        <div class="stat-box">
          <div class="stat-label">Medium Risk</div>
          <div class="stat-value" id="stat-medium" style="color:#facc15;">0</div>
        </div>
        <div class="stat-box">
          <div class="stat-label">Low Risk</div>
          <div class="stat-value" id="stat-low" style="color:#4ade80;">0</div>
        </div>
      </div>

      <div class="footprint-grid">
        <div class="footprint-panel">
          <h3>Emails</h3>
          <ul id="fp-emails" class="tag-list"></ul>
        </div>
        <div class="footprint-panel">
          <h3>Phone Numbers</h3>
          <ul id="fp-phones" class="tag-list"></ul>
        </div>
        <div class="footprint-panel">
          <h3>Google Calendar (.ics)</h3>
          <ul id="fp-calendars" class="tag-list"></ul>
        </div>
        <div class="footprint-panel">
          <h3>Profiles</h3>
          <ul id="fp-profiles" class="tag-list"></ul>
        </div>
      </div>

      <div class="table-toolbar">
        <div class="filter-pills" role="group" aria-label="Filter findings by risk or leak type">
          <button type="button" class="pill-btn" data-filter="ALL" aria-pressed="true">All</button>
          <button type="button" class="pill-btn" data-filter="High" aria-pressed="false">High Risk</button>
          <button type="button" class="pill-btn" data-filter="Medium" aria-pressed="false">Medium Risk</button>
          <button type="button" class="pill-btn" data-filter="Low" aria-pressed="false">Low Risk</button>
          <button type="button" class="pill-btn" data-filter="EMAIL" aria-pressed="false">Email Leaks</button>
          <button type="button" class="pill-btn" data-filter="PHONE" aria-pressed="false">Phone Leaks</button>
        </div>
        <div style="min-width:220px;">
          <label for="table-filter-input" class="visually-hidden">Filter findings</label>
          <input
            type="search"
            id="table-filter-input"
            placeholder="Filter results..."
            autocomplete="off"
            autocorrect="off"
            spellcheck="false"
            style="min-height:34px;padding:0.3rem 0.65rem;font-size:0.8rem;"
          >
        </div>
      </div>

      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Risk</th>
              <th>Conf</th>
              <th>Category</th>
              <th>Reference</th>
              <th>Signals</th>
              <th>Remediation</th>
            </tr>
          </thead>
          <tbody id="findings-tbody"></tbody>
        </table>
      </div>
    </section>
  </main>

  <script>
    const sessionToken = document.querySelector('meta[name="stalker-session-token"]').content;
    function apiFetch(url, options = {}) {
      return fetch(url, { ...options, headers: { ...options.headers, 'X-Stalker-Token': sessionToken } });
    }

    (function () {
      let hasKey = __HAS_PAIRING_KEY__;
      const pairing = id => document.getElementById('pair-' + id);
      const dialog = pairing('dialog');
      const generate = pairing('generate');
      const code = pairing('code');
      const message = pairing('message');
      let hideTimer;
      function clearCode() {
        clearTimeout(hideTimer);
        code.value = '';
        pairing('result').hidden = true;
        generate.hidden = false;
        message.textContent = '';
      }
      function openPairing() {
        clearCode();
        pairing('info').textContent = hasKey
          ? 'A code already exists. If you changed browsers, reinstalled Firefox or removed the extension, replace the code and save it in your new profile.'
          : 'Set this up once per browser profile. You can skip this step for background searches.';
        generate.textContent = hasKey ? 'Replace code' : 'Generate code';
        pairing('close').textContent = hasKey ? 'Close' : 'Skip for now';
        dialog.showModal();
      }
      pairing('open').onclick = openPairing;
      pairing('close').onclick = () => dialog.close();
      dialog.onclose = clearCode;
      window.addEventListener('pagehide', clearCode);
      generate.onclick = async () => {
        if (hasKey && !confirm('Replace the code? All profiles using the old code will need the new one for future scans.')) return;
        generate.disabled = true;
        try {
          const response = await apiFetch('/api/pair', {method:'POST', body:hasKey ? 'replace' : 'create'});
          const result = await response.json();
          if (!response.ok) {
            message.textContent = result.error;
            return;
          }
          hasKey = true;
          if (!dialog.open) return;
          generate.hidden = true;
          generate.textContent = 'Replace code';
          pairing('close').textContent = 'Done';
          pairing('info').textContent = 'Save this code once. It stays valid across restarts.';
          code.value = result.code;
          pairing('result').hidden = false;
          pairing('copy').focus();
          message.textContent = 'The code will be hidden in two minutes.';
          hideTimer = setTimeout(() => {
            clearCode();
            message.textContent = 'Code hidden. If you missed it, select Replace code.';
          }, 120000);
        } catch {
          message.textContent = 'Could not reach the app. Reload the dashboard and try again.';
        } finally {
          generate.disabled = false;
        }
      };
      pairing('copy').onclick = async () => {
        try {
          await navigator.clipboard.writeText(code.value);
          message.textContent = 'Copied. Paste into the Firefox companion and select Save code.';
        } catch {
          code.select();
          message.textContent = 'Use the Copy command to copy the selected code.';
        }
      };
      if (!hasKey) openPairing();

      const form = document.getElementById('scan-form');
      const nameInput = document.getElementById('full-name');
      const emailInput = document.getElementById('email');
      const emailScopeSelect = document.getElementById('email-scope');
      const phoneInput = document.getElementById('phone');
      const phoneCcSelect = document.getElementById('phone-cc');
      const phoneCcCustomInput = document.getElementById('phone-cc-custom');
      const phoneHint = document.getElementById('phone-hint');
      const phoneScopeSelect = document.getElementById('phone-scope');
      const contextInput = document.getElementById('context');
      const pagesSelect = document.getElementById('pages');
      const strictContextInput = document.getElementById('strict-context');
      const deepVerifyInput = document.getElementById('deep-verify');
      const identityAlert = document.getElementById('identity-required-error');
      const submitBtn = document.getElementById('submit-btn');
      const stopBtn = document.getElementById('stop-btn');
      const statusStopBtn = document.getElementById('status-stop-btn');
      const purgeBtn = document.getElementById('purge-btn');
      const statusBar = document.getElementById('status-bar');
      const statusText = document.getElementById('status-text');
      const verifyAlert = document.getElementById('verify-alert');
      const verifyAlertTitle = document.getElementById('verify-alert-title');
      const verifyAlertBody = document.getElementById('verify-alert-body');
      const precautionNote = document.getElementById('precaution-note');
      const resultsSection = document.getElementById('results-section');
      const findingsTbody = document.getElementById('findings-tbody');
      const filterInput = document.getElementById('table-filter-input');

      let currentReportData = null;
      let activeRiskFilter = 'ALL';
      let isScanningNow = false;
      let lastIncognitoState = '';
      let emailScopeManuallySet = false;

      function getEffectiveCountryCode() {
        const sel = phoneCcSelect ? phoneCcSelect.value : '+91';
        if (sel === 'none') return 'none';
        if (sel === 'custom') {
          const digits = (phoneCcCustomInput ? phoneCcCustomInput.value : '').replace(/[^\d]/g, '');
          return digits ? `+${digits}` : 'none';
        }
        return sel;
      }

      function updatePhoneHint() {
        const sel = phoneCcSelect ? phoneCcSelect.value : '+91';
        if (phoneCcCustomInput) {
          phoneCcCustomInput.hidden = sel !== 'custom';
        }
        const cc = getEffectiveCountryCode();
        if (phoneHint) {
          if (cc === 'none') {
            phoneHint.textContent = 'Searches exact number only (without country code)';
          } else {
            phoneHint.textContent = `Searches both with (${cc}) & without country code`;
          }
        }
      }
      if (phoneCcSelect) {
        phoneCcSelect.addEventListener('change', () => {
          updatePhoneHint();
          if (phoneCcSelect.value === 'custom' && phoneCcCustomInput) {
            phoneCcCustomInput.focus();
          }
        });
      }
      if (phoneCcCustomInput) {
        phoneCcCustomInput.addEventListener('input', updatePhoneHint);
      }
      updatePhoneHint();

      if (emailScopeSelect) {
        emailScopeSelect.addEventListener('change', () => {
          emailScopeManuallySet = true;
        });
      }

      emailInput.addEventListener('input', () => {
        if (!emailScopeManuallySet && emailScopeSelect) {
          emailScopeSelect.value =
            emailInput.value.trim().length > 0 ? 'target_only' : 'all_associated';
        }
      });

      async function triggerStopSearch() {
        if (!isScanningNow) return;
        stopBtn.disabled = true;
        statusStopBtn.disabled = true;
        stopBtn.textContent = 'Stopping...';
        statusStopBtn.textContent = 'Stopping...';
        statusText.textContent = 'Stopping search and finalizing collected results...';
        try {
          await apiFetch('/api/stop', { method: 'POST' });
        } catch (_) {}
      }

      stopBtn.addEventListener('click', triggerStopSearch);
      statusStopBtn.addEventListener('click', triggerStopSearch);

      function updatePrecautionText() {
        const mode = document.querySelector('input[name="browser_mode"]:checked')?.value || 'open_google';
        const incAllowed = document.documentElement.dataset.stalkerIncognitoAllowed || '';
        lastIncognitoState = `${mode}:${incAllowed}`;

        if (mode === 'open_google') {
          precautionNote.hidden = false;
          precautionNote.style.borderColor = 'var(--border)';
          precautionNote.style.color = '#a3a3a3';
          precautionNote.innerHTML = '';
          const b = document.createElement('strong');
          b.textContent = 'Precaution: ';
          precautionNote.appendChild(b);
          precautionNote.appendChild(
            document.createTextNode(
              'If Google asks you to sign in, close that tab. You can skip verification without entering account details. Leave other tabs open to sync.'
            )
          );
        } else if (mode === 'incognito') {
          precautionNote.hidden = false;
          precautionNote.innerHTML = '';
          if (incAllowed === 'false') {
            precautionNote.style.borderColor = '#eab308';
            precautionNote.style.color = '#fde047';
            const b = document.createElement('strong');
            b.style.color = '#facc15';
            b.textContent = 'Action Required in Firefox for Incognito Mode: ';
            precautionNote.appendChild(b);
            precautionNote.appendChild(
              document.createTextNode(
                'Firefox disables extensions in Private Windows by default (and resets it whenever you load a temporary add-on). Open a tab to about:addons → click Stalker Search Companion → set "Run in Private Windows" to "Allow". This message will turn green automatically once enabled.'
              )
            );
          } else if (incAllowed === 'true') {
            precautionNote.style.borderColor = '#22c55e';
            precautionNote.style.color = '#bbf7d0';
            const b = document.createElement('strong');
            b.style.color = '#4ade80';
            b.textContent = '✓ Private Window Permission Enabled: ';
            precautionNote.appendChild(b);
            precautionNote.appendChild(
              document.createTextNode(
                'If Google asks you to sign in, close that tab. You can skip verification without entering account details. Leave other tabs open to sync.'
              )
            );
          } else {
            precautionNote.style.borderColor = 'var(--border)';
            precautionNote.style.color = '#a3a3a3';
            const b = document.createElement('strong');
            b.textContent = 'Incognito Precaution: ';
            precautionNote.appendChild(b);
            precautionNote.appendChild(
              document.createTextNode(
                'Make sure "Run in Private Windows: Allow" is enabled for Stalker Search Companion in about:addons. Tabs will auto-close automatically once synced.'
              )
            );
          }
        } else {
          precautionNote.hidden = true;
        }
      }

      document.querySelectorAll('input[name="browser_mode"]').forEach((r) => {
        r.addEventListener('change', updatePrecautionText);
      });
      updatePrecautionText();

      async function pollBackendCompanionState() {
        try {
          const resp = await apiFetch('/api/status');
          if (!resp.ok) return;
          const st = await resp.json();
          if (st.companion_connected) {
            document.documentElement.dataset.stalkerCompanion = 'active';
            if (typeof st.incognito_allowed === 'boolean') {
              document.documentElement.dataset.stalkerIncognitoAllowed = st.incognito_allowed
                ? 'true'
                : 'false';
            }
          } else {
            delete document.documentElement.dataset.stalkerCompanion;
            delete document.documentElement.dataset.stalkerIncognitoAllowed;
          }
        } catch (_) {}
      }
      pollBackendCompanionState();
      setInterval(pollBackendCompanionState, 1800);

      setInterval(() => {
        const mode = document.querySelector('input[name="browser_mode"]:checked')?.value || 'open_google';
        const incAllowed = document.documentElement.dataset.stalkerIncognitoAllowed || '';
        if (`${mode}:${incAllowed}` !== lastIncognitoState) {
          updatePrecautionText();
          if (incAllowed === 'true') {
            verifyAlert.classList.remove('active');
          }
        }
      }, 800);

      window.addEventListener('pagehide', () => {
        try {
          navigator.sendBeacon('/api/ui_closed', sessionToken);
        } catch (_) {}
      });

      const quitBtn = document.getElementById('quit-btn');
      if (quitBtn) {
        quitBtn.addEventListener('click', async () => {
          try {
            await apiFetch('/api/quit', { method: 'POST' });
          } catch (_) {}
          try {
            window.close();
          } catch (_) {}
        });
      }

      window.addEventListener('beforeunload', (e) => {
        if (!isScanningNow) return;
        e.preventDefault();
        e.returnValue = 'Scan in progress. Do not close until finished.';
      });

      const linkError = (el, shown) => {
        const errorId = el.dataset.error;
        if (!errorId) return;
        const ids = (el.getAttribute('aria-describedby') || '').split(/\s+/).filter((id) => id && id !== errorId);
        if (shown) ids.push(errorId);
        if (ids.length) el.setAttribute('aria-describedby', ids.join(' '));
        else el.removeAttribute('aria-describedby');
      };

      const announcer = document.createElement('div');
      announcer.setAttribute('aria-live', 'polite');
      announcer.classList.add('visually-hidden');
      document.body.append(announcer);

      const flagged = new WeakSet();
      const syncAria = (el) => {
        if (!el.matches || !el.matches('input, select, textarea')) return;
        const invalid = el.matches(':user-invalid') || el.classList.contains('user-invalid-fallback');
        if (invalid) {
          el.setAttribute('aria-invalid', 'true');
          linkError(el, true);
          flagged.add(el);
        } else if (flagged.has(el) || el.getAttribute('aria-invalid') !== 'true') {
          el.setAttribute('aria-invalid', 'false');
          linkError(el, false);
          flagged.delete(el);
        }
      };

      document.querySelectorAll('input, select, textarea').forEach((el) => syncAria(el));
      document.addEventListener('blur', (e) => syncAria(e.target), true);

      function hasAtLeastOneIdentifier() {
        return (
          nameInput.value.trim().length > 0 ||
          emailInput.value.trim().length > 0 ||
          phoneInput.value.trim().length > 0
        );
      }

      [nameInput, emailInput, phoneInput].forEach((input) => {
        input.addEventListener('input', () => {
          if (hasAtLeastOneIdentifier()) {
            identityAlert.classList.remove('visible');
            [nameInput, emailInput, phoneInput].forEach((el) => {
              el.classList.remove('user-invalid-fallback');
              el.setAttribute('aria-invalid', 'false');
            });
          }
          syncAria(input);
        });
      });

      form.addEventListener('reset', () => {
        identityAlert.classList.remove('visible');
        emailScopeManuallySet = false;
        setTimeout(() => {
          updatePhoneHint();
          document.querySelectorAll('input, select, textarea').forEach((el) => {
            el.classList.remove('user-invalid-fallback');
            syncAria(el);
          });
        });
      });

      purgeBtn.addEventListener('click', async () => {
        try {
          const resp = await apiFetch('/api/clean', { method: 'POST' });
          const data = await resp.json();
          form.reset();
          resultsSection.hidden = true;
          currentReportData = null;
          announcer.textContent = data.message || 'Cache cleared.';
          purgeBtn.textContent = 'Cleared';
          setTimeout(() => {
            purgeBtn.textContent = 'Clear Cache';
          }, 2000);
        } catch (_) {}
      });

      form.addEventListener('submit', async (e) => {
        e.preventDefault();

        if (!hasAtLeastOneIdentifier()) {
          identityAlert.classList.add('visible');
          nameInput.classList.add('user-invalid-fallback');
          nameInput.setAttribute('aria-invalid', 'true');
          nameInput.focus();
          return;
        }

        if (emailInput.value.trim().length > 0 && !emailInput.validity.valid) {
          emailInput.classList.add('user-invalid-fallback');
          syncAria(emailInput);
          emailInput.focus();
          return;
        }

        identityAlert.classList.remove('visible');
        verifyAlert.classList.remove('active');
        const browserMode =
          document.querySelector('input[name="browser_mode"]:checked')?.value || 'open_google';

        if (!hasKey && ['open_google', 'incognito'].includes(browserMode)) {
          openPairing();
          return;
        }
        if (
          browserMode === 'incognito' &&
          document.documentElement.dataset.stalkerIncognitoAllowed === 'false'
        ) {
          verifyAlertTitle.textContent =
            'Enable "Run in Private Windows: Allow" in about:addons First';
          verifyAlertBody.textContent =
            'Firefox currently blocks Stalker Search Companion from running inside Private Windows (Firefox resets this every time you load a temporary add-on). Open a new tab to about:addons → click Stalker Search Companion → set "Run in Private Windows" to "Allow", then click Search Footprint again.';
          verifyAlert.classList.add('active');
          verifyAlert.scrollIntoView({ behavior: 'smooth', block: 'center' });
          return;
        }

        isScanningNow = true;
        submitBtn.disabled = true;
        stopBtn.hidden = false;
        stopBtn.disabled = false;
        stopBtn.textContent = 'Stop Search';
        statusStopBtn.disabled = false;
        statusStopBtn.textContent = 'Stop Search';
        statusBar.classList.add('active');
        if (browserMode === 'open_google') {
          statusText.textContent =
            'Opening Google tabs. Close any tab asking you to sign in. Other tabs can continue.';
        } else if (browserMode === 'incognito') {
          statusText.textContent =
            'Opening Google tabs. Close any tab asking you to sign in. Other tabs can continue.';
        } else {
          statusText.textContent =
            'Scanning public sources and web dorks in background...';
        }

        const scanStartedAt = Date.now();
        let statusPoller = null;
        if (browserMode === 'open_google' || browserMode === 'incognito') {
          statusPoller = setInterval(async () => {
            try {
              const sResp = await apiFetch('/api/status');
              if (!sResp.ok) return;
              const st = await sResp.json();
              if (st.status_message) {
                statusText.textContent = st.status_message;
              }
              if (!isScanningNow) return;
              const waiting = st.active && st.tabs_completed < st.expected_tabs;
              const delayed = waiting && Date.now() - scanStartedAt > 8000;
              if (waiting && (st.human_verify_needed || delayed)) {
                verifyAlertTitle.textContent = 'No Google account required';
                verifyAlertBody.textContent =
                  'Close any tab asking you to sign in. For a CAPTCHA, choose Skip this tab or complete it manually. Other tabs can continue.' +
                  (browserMode === 'incognito' && !st.tabs_pinged
                    ? ' Check that Firefox allows the companion in private windows.' : '');
                verifyAlert.classList.add('active');
              } else {
                verifyAlert.classList.remove('active');
              }
            } catch (_) {}
          }, 650);
        }

        try {
          const payload = {
            name: nameInput.value.trim(),
            aliases: '',
            email: emailInput.value.trim(),
            phone: phoneInput.value.trim(),
            phone_country_code: getEffectiveCountryCode(),
            email_scope: emailScopeSelect ? emailScopeSelect.value : 'all_associated',
            phone_scope: phoneScopeSelect ? phoneScopeSelect.value : 'target_only',
            context: contextInput.value.trim(),
            strict_context: strictContextInput.checked,
            browser_mode: browserMode,
            pages: parseInt(pagesSelect.value, 10) || 10,
            deep_verify: deepVerifyInput.checked,
          };

          const resp = await apiFetch('/api/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload),
          });
          const data = await resp.json();

          if (!resp.ok || data.error) {
            identityAlert.textContent = data.error || 'Scan failed.';
            identityAlert.classList.add('visible');
            return;
          }

          currentReportData = data;
          renderReport(data);
        } catch (_) {
          identityAlert.textContent = 'Could not reach local scan server.';
          identityAlert.classList.add('visible');
        } finally {
          isScanningNow = false;
          if (statusPoller) clearInterval(statusPoller);
          verifyAlert.classList.remove('active');
          submitBtn.disabled = false;
          stopBtn.hidden = true;
          stopBtn.disabled = false;
          stopBtn.textContent = 'Stop Search';
          statusStopBtn.disabled = false;
          statusStopBtn.textContent = 'Stop Search';
          statusBar.classList.remove('active');
        }
      });

      function createTagList(containerId, items, emptyLabel) {
        const ul = document.getElementById(containerId);
        ul.textContent = '';
        if (!items || items.length === 0) {
          const li = document.createElement('li');
          li.className = 'tag';
          li.style.color = 'var(--text-muted)';
          li.textContent = emptyLabel;
          ul.appendChild(li);
          return;
        }
        items.forEach((item) => {
          const li = document.createElement('li');
          li.className = 'tag';
          if (item.startsWith('http://') || item.startsWith('https://')) {
            const a = document.createElement('a');
            a.href = item;
            a.target = '_blank';
            a.rel = 'noopener noreferrer';
            a.textContent = item.replace(/^https?:\/\/(www\.)?/, '');
            li.appendChild(a);
          } else {
            li.textContent = item;
          }
          ul.appendChild(li);
        });
      }

      function formatLeakSignal(leak) {
        if (typeof leak === 'string') return leak;
        if (leak.Email) return `Email: ${leak.Email}`;
        if (leak.Phone) return `Phone: ${leak.Phone}`;
        if (leak.DocumentFile) return `File: ${leak.DocumentFile}`;
        if (leak.SensitiveKeyword) return `Keyword: ${leak.SensitiveKeyword}`;
        return JSON.stringify(leak);
      }

      function renderReport(data) {
        resultsSection.hidden = false;
        const warningBox = document.getElementById('provider-warnings');
        const warningList = document.getElementById('provider-warning-list');
        warningList.textContent = '';
        const warnings = data.provider_warnings || [];
        warningBox.hidden = warnings.length === 0;
        warnings.forEach((warning) => {
          const item = document.createElement('li');
          item.textContent = warning;
          warningList.appendChild(item);
        });
        const manual = document.getElementById('manual-search-list');
        manual.textContent = '';
        document.getElementById('manual-searches').hidden = !(data.manual_searches || []).length;
        const destinations = new Map([
          ['DuckDuckGo', ['https://duckduckgo.com/', 'q']],
          ['Reddit', ['https://www.reddit.com/search/', 'q']],
          ['DataCite', ['https://commons.datacite.org/doi.org', 'query']],
        ]);
        for (const [provider, query] of data.manual_searches || []) {
          if (!destinations.has(provider)) continue;
          const item = document.createElement('li');
          const button = document.createElement('button');
          button.type = 'button';
          button.className = 'btn btn-ghost';
          button.textContent = provider;
          button.addEventListener('click', () => {
            const [base, key] = destinations.get(provider);
            const url = new URL(base);
            url.searchParams.set(key, query);
            window.open(url.href, '_blank', 'noopener,noreferrer');
          });
          item.appendChild(button);
          item.appendChild(document.createTextNode(' ' + query));
          manual.appendChild(item);
        }
        const stopBadge = data.stopped ? ' · Stopped early by user' : '';
        document.getElementById('results-subtitle').textContent =
          `${data.target_label} · ${data.raw_hits_count} raw hits analyzed${stopBadge}`;

        document.getElementById('stat-total').textContent = data.summary.total;
        document.getElementById('stat-high').textContent = data.summary.high_risk;
        document.getElementById('stat-medium').textContent = data.summary.medium_risk;
        document.getElementById('stat-low').textContent = data.summary.low_risk;

        createTagList('fp-emails', data.summary.discovered_emails, 'None');
        createTagList('fp-phones', data.summary.discovered_phones, 'None');
        createTagList('fp-calendars', data.summary.public_calendars, warnings.length ? 'None found; some sources unavailable' : 'None found');
        createTagList('fp-profiles', data.summary.profiles, 'None');

        renderTableRows();
        resultsSection.scrollIntoView({ behavior: 'smooth', block: 'start' });
      }

      function renderTableRows() {
        findingsTbody.textContent = '';
        if (!currentReportData || !currentReportData.findings) return;

        const queryFilter = filterInput.value.trim().toLowerCase();
        const filtered = currentReportData.findings.filter((f) => {
          if (activeRiskFilter === 'EMAIL') {
            if (!(f.pii_leaks || []).some((l) => l && l.Email)) return false;
          } else if (activeRiskFilter === 'PHONE') {
            if (!(f.pii_leaks || []).some((l) => l && l.Phone)) return false;
          } else if (activeRiskFilter !== 'ALL' && f.risk_level !== activeRiskFilter) {
            return false;
          }
          if (!queryFilter) return true;
          const hay = `${f.title} ${f.url} ${f.snippet} ${f.domain}`.toLowerCase();
          return hay.includes(queryFilter);
        });

        if (filtered.length === 0) {
          const tr = document.createElement('tr');
          const td = document.createElement('td');
          td.colSpan = 6;
          td.style.textAlign = 'center';
          td.style.color = 'var(--text-muted)';
          td.style.padding = '2rem';
          td.textContent = 'No matching public exposures found.';
          tr.appendChild(td);
          findingsTbody.appendChild(tr);
          return;
        }

        filtered.forEach((f) => {
          const tr = document.createElement('tr');

          const tdRisk = document.createElement('td');
          const badge = document.createElement('span');
          const riskUpper = String(f.risk_level).toUpperCase();
          badge.className =
            riskUpper === 'HIGH'
              ? 'badge badge-high'
              : riskUpper === 'MEDIUM'
              ? 'badge badge-medium'
              : 'badge badge-low';
          badge.textContent = riskUpper;
          tdRisk.appendChild(badge);
          tr.appendChild(tdRisk);

          const tdConf = document.createElement('td');
          tdConf.style.fontWeight = '600';
          tdConf.textContent = `${Math.round(f.confidence * 100)}%`;
          tr.appendChild(tdConf);

          const tdCat = document.createElement('td');
          tdCat.style.color = 'var(--text-muted)';
          tdCat.textContent = (f.categories || []).join(', ');
          tr.appendChild(tdCat);

          const tdRef = document.createElement('td');
          const titleLink = document.createElement('a');
          titleLink.href = f.url;
          titleLink.target = '_blank';
          titleLink.rel = 'noopener noreferrer';
          titleLink.style.fontWeight = '600';
          titleLink.textContent = f.title || f.url;
          tdRef.appendChild(titleLink);

          const urlDiv = document.createElement('div');
          urlDiv.style.fontSize = '0.74rem';
          urlDiv.style.color = '#737373';
          urlDiv.style.wordBreak = 'break-all';
          urlDiv.textContent = f.url.includes('/goto?')
            ? `${f.domain || 'google.com'} · Google Web Result`
            : f.url;
          tdRef.appendChild(urlDiv);

          if (f.snippet) {
            const snipDiv = document.createElement('div');
            snipDiv.className = 'snippet-text';
            snipDiv.textContent = f.snippet;
            tdRef.appendChild(snipDiv);
          }
          tr.appendChild(tdRef);

          const tdSignals = document.createElement('td');
          const signals = [];
          (f.pii_leaks || []).forEach((l) => signals.push(formatLeakSignal(l)));
          (f.matched_context || []).forEach((c) => signals.push(`Context: ${c}`));
          if (f.page_verified) signals.push('Verified');
          tdSignals.textContent = signals.length ? signals.join(' · ') : 'Name Match';
          tr.appendChild(tdSignals);

          const tdRem = document.createElement('td');
          tdRem.className = 'remediation-box';
          const advDiv = document.createElement('div');
          advDiv.textContent = f.remediation_advice || '';
          tdRem.appendChild(advDiv);

          if (f.remediation_url) {
            const remLink = document.createElement('a');
            remLink.href = f.remediation_url;
            remLink.target = '_blank';
            remLink.rel = 'noopener noreferrer';
            remLink.style.display = 'inline-block';
            remLink.style.marginTop = '0.3rem';
            remLink.style.fontWeight = '500';
            remLink.textContent = 'Opt-Out / Settings →';
            tdRem.appendChild(remLink);
          }
          tr.appendChild(tdRem);

          findingsTbody.appendChild(tr);
        });
      }

      document.querySelectorAll('.pill-btn').forEach((btn) => {
        btn.addEventListener('click', () => {
          document.querySelectorAll('.pill-btn').forEach((b) => b.setAttribute('aria-pressed', 'false'));
          btn.setAttribute('aria-pressed', 'true');
          activeRiskFilter = btn.dataset.filter;
          renderTableRows();
        });
      });

      filterInput.addEventListener('input', () => renderTableRows());

      document.getElementById('export-json-btn').addEventListener('click', () => {
        if (!currentReportData) return;
        const { manual_searches, ...exportData } = currentReportData;
        const blob = new Blob([JSON.stringify(exportData, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'footprint-report.json';
        a.click();
        URL.revokeObjectURL(url);
      });

      document.getElementById('export-md-btn').addEventListener('click', () => {
        if (!currentReportData) return;
        const d = currentReportData;
        const lines = [
          `# Digital Footprint Privacy Report`,
          `- **Target**: ${d.target_label}`,
          `- **Total Unique References**: ${d.summary.total} (High: ${d.summary.high_risk}, Medium: ${d.summary.medium_risk}, Low: ${d.summary.low_risk})`,
          ``,
          `## Findings`,
          ``,
        ];
        if ((d.provider_warnings || []).length) {
          lines.push('## Incomplete coverage', '');
          d.provider_warnings.forEach((warning) => lines.push(`- ${warning}`));
          lines.push('');
        }
        (d.findings || []).forEach((f, idx) => {
          lines.push(`### ${idx + 1}. [${String(f.risk_level).toUpperCase()}] ${f.title}`);
          lines.push(`- **URL**: ${f.url}`);
          lines.push(`- **Confidence**: ${Math.round(f.confidence * 100)}%`);
          if (f.snippet) lines.push(`- **Snippet**: ${f.snippet}`);
          if (f.remediation_advice) lines.push(`- **Remediation**: ${f.remediation_advice}`);
          if (f.remediation_url) lines.push(`- **Opt-Out Link**: ${f.remediation_url}`);
          lines.push(``);
        });
        const blob = new Blob([lines.join('\n')], { type: 'text/markdown' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'footprint-report.md';
        a.click();
        URL.revokeObjectURL(url);
      });
    })();
  </script>
</body>
</html>
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_overlapping_scan_without_changing_state() {
        let _lock = SCAN_LOCK.lock().await;
        let req =
            serde_json::from_str(r#"{"name":"Example Person","browser_mode":"none"}"#).unwrap();
        let error = execute_ui_scan(req).await.unwrap_err();
        assert!(error.to_string().contains("already running"));
    }
}

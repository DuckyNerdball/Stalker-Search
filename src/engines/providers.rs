//! Per-scan provider failures. Messages never include query URLs or identifiers.
use anyhow::{anyhow, Result};
use reqwest::{RequestBuilder, Response, StatusCode};
use serde::de::DeserializeOwned;
use std::cell::RefCell;
use std::collections::{BTreeSet, HashSet};
use std::future::Future;

tokio::task_local! {
    static DIAGNOSTICS: RefCell<Diagnostics>;
}

#[derive(Default)]
struct Diagnostics {
    warnings: BTreeSet<String>,
    suspended: HashSet<String>,
    failed: HashSet<String>,
}

pub async fn collect<T>(future: impl Future<Output = T>) -> (T, Vec<String>) {
    DIAGNOSTICS
        .scope(RefCell::new(Diagnostics::default()), async {
            let result = future.await;
            let warnings =
                DIAGNOSTICS.with(|state| state.borrow().warnings.iter().cloned().collect());
            (result, warnings)
        })
        .await
}

fn provider_name(host: &str) -> &str {
    match host {
        "api.github.com" => "GitHub",
        "public.api.bsky.app" => "Bluesky",
        "api.datacite.org" => "DataCite",
        "gitlab.com" => "GitLab",
        "api.stackexchange.com" => "Stack Exchange",
        "registry.npmjs.org" => "npm",
        "crates.io" => "crates.io",
        "hub.docker.com" => "Docker Hub",
        "www.reddit.com" => "Reddit",
        "hn.algolia.com" => "Hacker News",
        "news.google.com" => "Google News",
        "export.arxiv.org" => "arXiv",
        "api.openalex.org" => "OpenAlex",
        "pub.orcid.org" => "ORCID",
        "api.semanticscholar.org" => "Semantic Scholar",
        "api.crossref.org" => "Crossref",
        "archive.org" => "Internet Archive",
        "en.wikipedia.org" => "Wikipedia",
        "www.wikidata.org" => "Wikidata",
        "keybase.io" => "Keybase",
        "calendar.google.com" => "Google Calendar",
        "en.gravatar.com" => "Gravatar",
        "keys.openpgp.org" => "OpenPGP",
        "html.duckduckgo.com" => "DuckDuckGo",
        "searxng" => "SearXNG",
        "verification" => "Live verification",
        _ => "Configured search provider",
    }
}

fn warn(host: &str, reason: &str, suspend: bool) {
    let _ = DIAGNOSTICS.try_with(|state| {
        let mut state = state.borrow_mut();
        state
            .warnings
            .insert(format!("{}: {}", provider_name(host), reason));
        state.failed.insert(host.to_owned());
        if suspend {
            state.suspended.insert(host.to_owned());
        }
    });
}

pub(crate) fn failed(host: &str) -> bool {
    DIAGNOSTICS
        .try_with(|state| state.borrow().failed.contains(host))
        .unwrap_or(false)
}

pub(super) fn suspended(host: &str) -> bool {
    DIAGNOSTICS
        .try_with(|state| state.borrow().suspended.contains(host))
        .unwrap_or(false)
}

pub trait RequestExt {
    async fn send_checked(self) -> Result<ProviderResponse>;
    async fn send_optional(self) -> Result<ProviderResponse>;
}

impl RequestExt for RequestBuilder {
    async fn send_checked(self) -> Result<ProviderResponse> {
        send(self, false).await
    }
    async fn send_optional(self) -> Result<ProviderResponse> {
        send(self, true).await
    }
}

// Retry one transient DataCite server error within the original time budget.
// Refusals, rate limits and server-specified retry schedules are left alone.
async fn datacite_request(request: RequestBuilder) -> reqwest::Result<Response> {
    use std::time::{Duration, Instant};
    let budget = Duration::from_secs(30);
    let started = Instant::now();
    let retry = request.try_clone();
    let first = request.timeout(budget).send().await?;
    if !matches!(first.status().as_u16(), 500 | 502 | 503 | 504)
        || first.headers().contains_key(reqwest::header::RETRY_AFTER)
        || budget.saturating_sub(started.elapsed()) < Duration::from_secs(4)
    {
        return Ok(first);
    }
    let Some(retry) = retry else { return Ok(first) };
    drop(first);
    tokio::time::sleep(Duration::from_secs(1)).await;
    retry.timeout(budget.saturating_sub(started.elapsed())).send().await
}

async fn send(request: RequestBuilder, optional: bool) -> Result<ProviderResponse> {
    let host = request
        .try_clone()
        .and_then(|r| r.build().ok())
        .and_then(|r| r.url().host_str().map(str::to_owned))
        .unwrap_or_default();
    if suspended(&host) {
        return Err(anyhow!(
            "HUMAN_VERIFICATION_REQUIRED: {} unavailable for this scan",
            provider_name(&host)
        ));
    }
    let response = if host == "api.datacite.org" {
        datacite_request(request).await
    } else {
        request.send().await
    }.map_err(|error| {
        let reason = if error.is_timeout() {
            "request timed out"
        } else {
            "request failed"
        };
        warn(&host, reason, false);
        anyhow!("{}: {}", provider_name(&host), reason)
    })?;
    let status = response.status();
    if !status.is_success() && !(optional && status == StatusCode::NOT_FOUND) {
        let suspend = matches!(
            status,
            StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS
        );
        let reason = match status {
            StatusCode::FORBIDDEN => {
                "request refused (HTTP 403); skipped for the rest of this scan".to_owned()
            }
            StatusCode::TOO_MANY_REQUESTS => {
                "rate limit reached (HTTP 429); skipped for the rest of this scan".to_owned()
            }
            _ => format!("request failed (HTTP {})", status.as_u16()),
        };
        warn(&host, &reason, suspend);
        let prefix = if suspend {
            "HUMAN_VERIFICATION_REQUIRED: "
        } else {
            ""
        };
        return Err(anyhow!("{}{}: {}", prefix, provider_name(&host), reason));
    }
    Ok(ProviderResponse {
        inner: response,
        host,
    })
}

pub async fn bounded_body(mut response: Response, limit: usize) -> Result<Vec<u8>> {
    if response
        .content_length()
        .is_some_and(|size| size > limit as u64)
    {
        anyhow::bail!("Response exceeds size limit");
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        anyhow::ensure!(
            chunk.len() <= limit - body.len(),
            "Response exceeds size limit"
        );
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

pub const PROVIDER_LIMIT: usize = 4 * 1024 * 1024;

pub struct ProviderResponse {
    inner: Response,
    host: String,
}

impl ProviderResponse {
    pub fn status(&self) -> StatusCode {
        self.inner.status()
    }

    pub async fn text(self) -> Result<String> {
        bounded_body(self.inner, PROVIDER_LIMIT)
            .await
            .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            .map_err(|_| {
                warn(&self.host, "response could not be read", false);
                anyhow!("{}: response could not be read", provider_name(&self.host))
            })
    }

    pub async fn json<T: DeserializeOwned>(self) -> Result<T> {
        bounded_body(self.inner, PROVIDER_LIMIT)
            .await
            .and_then(|bytes| Ok(serde_json::from_slice(&bytes)?))
            .map_err(|_| {
                warn(&self.host, "response format could not be read", false);
                anyhow!(
                    "{}: response format could not be read",
                    provider_name(&self.host)
                )
            })
    }
}

pub fn source_failed(host: &str, reason: &str) {
    warn(host, reason, false);
}

pub fn verification_required(host: &str) {
    warn(
        host,
        "verification required; skipped for the rest of this scan",
        true,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    async fn fixture(status: u16, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/?q=private-name@example.test",
            listener.local_addr().unwrap()
        );
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request).await.unwrap();
            let response = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            stream.write_all(response.as_bytes()).await.unwrap();
        });
        url
    }

    #[tokio::test]
    async fn refusals_are_reported_and_suspended_without_leaking_queries() {
        for status in [403, 429] {
            let url = fixture(status, "{}").await;
            let client = reqwest::Client::new();
            let (_, warnings) = collect(async {
                assert!(client.get(&url).send_checked().await.is_err());
                // The fixture is closed now; this must be skipped rather than retried.
                let error = client
                    .get(&url)
                    .send_checked()
                    .await
                    .err()
                    .unwrap()
                    .to_string();
                assert!(error.contains("unavailable for this scan"));
            })
            .await;
            assert_eq!(warnings.len(), 1);
            assert!(warnings[0].contains(&status.to_string()));
            assert!(!warnings[0].contains("private-name"));
            assert!(!warnings[0].contains("127.0.0.1"));
        }
    }

    #[tokio::test]
    async fn ordinary_missing_profiles_and_empty_results_are_not_failures() {
        let client = reqwest::Client::new();
        let (_, warnings) = collect(async {
            let missing = fixture(404, "{}").await;
            assert_eq!(
                client.get(missing).send_optional().await.unwrap().status(),
                StatusCode::NOT_FOUND
            );
            let empty = fixture(200, "[]").await;
            let parsed: Vec<String> = client
                .get(empty)
                .send_checked()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert!(parsed.is_empty());
        })
        .await;
        assert!(warnings.is_empty());
    }

    #[tokio::test]
    async fn invalid_responses_and_server_errors_are_distinct_from_no_results() {
        let client = reqwest::Client::new();
        let (_, warnings) = collect(async {
            let invalid = fixture(200, "not JSON").await;
            assert!(client
                .get(invalid)
                .send_checked()
                .await
                .unwrap()
                .json::<Vec<String>>()
                .await
                .is_err());
            let failure = fixture(503, "{}").await;
            assert!(client.get(failure).send_checked().await.is_err());
        })
        .await;
        assert_eq!(warnings.len(), 2);
        assert!(warnings.iter().any(|w| w.contains("response format")));
        assert!(warnings.iter().any(|w| w.contains("503")));
    }

    #[tokio::test]
    async fn scans_do_not_share_failures_or_suspensions() {
        let (_, warnings) = collect(async {
            warn("www.reddit.com", "unavailable", true);
            let (_, nested) = collect(async {
                assert!(!suspended("www.reddit.com"));
            })
            .await;
            assert!(nested.is_empty());
            assert!(suspended("www.reddit.com"));
        })
        .await;
        assert_eq!(warnings, vec!["Reddit: unavailable"]);
        let (_, next) = collect(async {
            assert!(!suspended("www.reddit.com"));
        })
        .await;
        assert!(next.is_empty());
    }

    #[tokio::test]
    async fn network_errors_do_not_expose_query_urls() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/secret?email=private@example.test",
            listener.local_addr().unwrap()
        );
        drop(listener);
        let (_, warnings) = collect(async {
            let error = reqwest::Client::new()
                .get(url)
                .send_checked()
                .await
                .err()
                .unwrap()
                .to_string();
            assert!(!error.contains("private"));
        })
        .await;
        assert_eq!(warnings, vec!["Configured search provider: request failed"]);
    }
}

#[tokio::test]
async fn enforces_advertised_and_chunked_limits() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for payload in [
        "Content-Length: 9000\r\n\r\n",
        "Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n",
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            socket.read(&mut [0; 4096]).await.unwrap();
            socket
                .write_all(format!("HTTP/1.1 200 OK\r\n{payload}").as_bytes())
                .await
                .unwrap();
        });
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(url)
            .send()
            .await
            .unwrap();
        assert!(bounded_body(response, 5)
            .await
            .unwrap_err()
            .to_string()
            .contains("size limit"));
    }
}

#[tokio::test]
async fn datacite_retries_one_server_error_but_respects_refusals() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for (first, extra, expected) in [
        (500, "", 200),
        (503, "Retry-After: 60\r\n", 503),
        (429, "", 429),
        (403, "", 403),
        (202, "", 202),
    ] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            for code in [first, 200].into_iter().take(if expected == 200 { 2 } else { 1 }) {
                let (mut stream, _) = listener.accept().await.unwrap();
                stream.read(&mut [0; 4096]).await.unwrap();
                stream.write_all(format!("HTTP/1.1 {code} Test\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            }
        });
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        assert_eq!(datacite_request(client.get(url)).await.unwrap().status().as_u16(), expected);
        server.await.unwrap();
    }
}

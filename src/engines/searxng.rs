use super::providers::{bounded_body, PROVIDER_LIMIT};
use crate::engines::SearchEngine;
use crate::models::{DorkQuery, RawSearchResult};
use anyhow::{bail, Context, Result};
use async_trait::async_trait;
use reqwest::Client;
use scraper::{Html, Selector};
use serde::Deserialize;
use std::time::Duration;

const BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

/// Self-hosted or public SearXNG instance client.
/// Supports multi-page pagination (`pageno=1, 2, 3...`) across both JSON and HTML modes.
pub struct SearxngSearch {
    client: Client,
    base_url: String,
}

impl SearxngSearch {
    pub fn new(base_url: String) -> Result<Self> {
        crate::config::validate_url(&base_url)?;
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .user_agent(BROWSER_UA)
            .build()?;
        let trimmed = base_url.trim_end_matches('/').to_string();
        Ok(Self {
            client,
            base_url: trimmed,
        })
    }

    async fn search_json(
        &self,
        endpoint: &str,
        dork: &DorkQuery,
        max_results: usize,
    ) -> Result<Vec<RawSearchResult>> {
        let mut all_results = Vec::new();
        let pages = max_results.div_ceil(10).min(5);

        for pageno in 1..=pages {
            let p_str = pageno.to_string();
            let resp = self
                .client
                .get(endpoint)
                .query(&[
                    ("q", dork.query.as_str()),
                    ("format", "json"),
                    ("pageno", p_str.as_str()),
                ])
                .send()
                .await?;

            if !resp.status().is_success() {
                if all_results.is_empty() {
                    bail!("SearXNG JSON returned HTTP {}", resp.status());
                }
                break;
            }

            let parsed: SearxngResponse =
                serde_json::from_slice(&bounded_body(resp, PROVIDER_LIMIT).await?)?;
            if parsed.results.is_empty() {
                break;
            }

            for item in parsed.results {
                if let Some(url) = item.url {
                    all_results.push(RawSearchResult {
                        title: item.title.unwrap_or_else(|| url.clone()),
                        url,
                        snippet: item.content.unwrap_or_default(),
                        category: dork.category,
                        dork_used: dork.query.clone(),
                        engine: "SearXNG (JSON)".to_string(),
                    });
                }
                if all_results.len() >= max_results {
                    break;
                }
            }

            if all_results.len() >= max_results {
                break;
            }
        }

        Ok(all_results)
    }

    async fn search_html(
        &self,
        endpoint: &str,
        dork: &DorkQuery,
        max_results: usize,
    ) -> Result<Vec<RawSearchResult>> {
        let mut all_results = Vec::new();
        let pages = max_results.div_ceil(10).min(5);
        let article_sel = Selector::parse("article.result, div.result").unwrap();
        let link_sel = Selector::parse("h3 a, a.url_header, h4 a").unwrap();
        let snippet_sel = Selector::parse("p.content, div.content, p.result-content").unwrap();

        for pageno in 1..=pages {
            let p_str = pageno.to_string();
            let resp = self
                .client
                .get(endpoint)
                .query(&[("q", dork.query.as_str()), ("pageno", p_str.as_str())])
                .send()
                .await
                .with_context(|| format!("Failed to reach SearXNG instance at {}", endpoint))?;

            let status = resp.status();
            if !status.is_success() {
                if all_results.is_empty() {
                    bail!("SearXNG HTML returned HTTP {}", status);
                }
                break;
            }

            let html =
                String::from_utf8_lossy(&bounded_body(resp, PROVIDER_LIMIT).await?).into_owned();
            if html.contains("Making sure you&#39;re not a bot!")
                || html.contains("Making sure you're not a bot!")
            {
                bail!(
                    "SearXNG instance at {} is gated by an anti-bot challenge.",
                    self.base_url
                );
            }

            let doc = Html::parse_document(&html);
            let mut page_hits = 0usize;
            for node in doc.select(&article_sel) {
                if all_results.len() >= max_results {
                    break;
                }
                let Some(link_el) = node.select(&link_sel).next() else {
                    continue;
                };
                let Some(href) = link_el.value().attr("href") else {
                    continue;
                };
                if !href.starts_with("http://") && !href.starts_with("https://") {
                    continue;
                }

                let title = link_el
                    .text()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .trim()
                    .to_string();
                let snippet = node
                    .select(&snippet_sel)
                    .next()
                    .map(|el| el.text().collect::<Vec<_>>().join(" ").trim().to_string())
                    .unwrap_or_default();

                all_results.push(RawSearchResult {
                    title: if title.is_empty() {
                        href.to_string()
                    } else {
                        title
                    },
                    url: href.to_string(),
                    snippet,
                    category: dork.category,
                    dork_used: dork.query.clone(),
                    engine: "SearXNG (HTML)".to_string(),
                });
                page_hits += 1;
            }

            if page_hits == 0 || all_results.len() >= max_results {
                break;
            }
        }

        Ok(all_results)
    }
}

#[derive(Debug, Deserialize)]
struct SearxngResponse {
    #[serde(default)]
    results: Vec<SearxngItem>,
}

#[derive(Debug, Deserialize)]
struct SearxngItem {
    title: Option<String>,
    url: Option<String>,
    content: Option<String>,
}

#[async_trait]
impl SearchEngine for SearxngSearch {
    fn name(&self) -> &'static str {
        "SearXNG Metasearch (Multi-Page)"
    }

    async fn search(&self, dork: &DorkQuery, max_results: usize) -> Result<Vec<RawSearchResult>> {
        if max_results > 50 {
            crate::engines::providers::source_failed("searxng", "Requested more than 50 results per query. SearXNG coverage is limited to five pages.");
        }
        let endpoint = format!("{}/search", self.base_url);

        if let Ok(hits) = self.search_json(&endpoint, dork, max_results).await {
            if !hits.is_empty() {
                return Ok(hits);
            }
        }

        // JSON is often disabled on an otherwise usable instance. Only report a
        // failure after the supported HTML fallback has also failed.
        let result = self.search_html(&endpoint, dork, max_results).await;
        if result.is_err() {
            crate::engines::providers::source_failed("searxng", "JSON and HTML searches failed");
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engines::providers::collect;
    use crate::models::DorkCategory;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn disabled_json_falls_back_to_public_html_without_a_failure_warning() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let engine = SearxngSearch::new(format!("http://{}", listener.local_addr().unwrap())).unwrap();
        let server = tokio::spawn(async move {
            for (status, body) in [(403, "JSON disabled"), (200, "<article class='result'><h3><a href='https://example.test/profile'>Jane Doe</a></h3><p class='content'>Public profile</p></article>")] {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut buf = [0; 4096];
                stream.read(&mut buf).await.unwrap();
                let response = format!("HTTP/1.1 {status} Test\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                stream.write_all(response.as_bytes()).await.unwrap();
            }
        });
        let query = DorkQuery { query: "Jane Doe".into(), description: "Fixture".into(), category: DorkCategory::SocialProfiles };
        let (result, warnings) = collect(engine.search(&query, 1)).await;
        let hits = result.unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].url, "https://example.test/profile");
        assert!(warnings.is_empty());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn failed_instance_is_reported_without_exposing_its_address() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let engine = SearxngSearch::new(format!("http://{}", listener.local_addr().unwrap())).unwrap();
        drop(listener);
        let query = DorkQuery { query: "Private Name".into(), description: "Fixture".into(), category: DorkCategory::SocialProfiles };
        let (result, warnings) = collect(engine.search(&query, 1)).await;
        assert!(result.is_err());
        assert_eq!(warnings, vec!["SearXNG: JSON and HTML searches failed"]);
    }
    #[tokio::test]
    async fn reports_five_page_limit() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let engine =
            SearxngSearch::new(format!("http://{}", listener.local_addr().unwrap())).unwrap();
        drop(listener);
        let query = DorkQuery {
            query: "fixture".into(),
            description: "Fixture".into(),
            category: DorkCategory::SocialProfiles,
        };
        let (_, warnings) = collect(engine.search(&query, 51)).await;
        assert!(warnings.iter().any(|w| w.contains("five pages")));
    }
}

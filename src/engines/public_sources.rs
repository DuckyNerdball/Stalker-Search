//! Additional public profile and research metadata sources; no credentials required.
use crate::dorks::ScanTarget;
use crate::engines::providers::RequestExt;
use crate::models::{DorkCategory, RawSearchResult};
use reqwest::Client;
use serde::Deserialize;
use url::Url;

#[derive(Deserialize)]
struct BlueskyResponse {
    actors: Vec<BlueskyActor>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BlueskyActor {
    did: String,
    handle: String,
    display_name: Option<String>,
    description: Option<String>,
}

pub async fn sweep_bluesky(client: &Client, target: &ScanTarget) -> Vec<RawSearchResult> {
    bluesky_search(
        client,
        target,
        "https://public.api.bsky.app/xrpc/app.bsky.actor.searchActors",
    )
    .await
}

async fn bluesky_search(
    client: &Client,
    target: &ScanTarget,
    endpoint: &str,
) -> Vec<RawSearchResult> {
    // Use name and handle fields; do not query the email or phone fields.
    let query = std::iter::once(&target.full_name)
        .chain(target.aliases.iter())
        .chain(target.usernames.iter())
        .map(|s| s.trim())
        .find(|s| !s.is_empty());
    let Some(query) = query else {
        return Vec::new();
    };
    let Ok(response) = client
        .get(endpoint)
        .query(&[("q", query), ("limit", "5")])
        .send_checked()
        .await
    else {
        return Vec::new();
    };
    let Ok(parsed) = response.json::<BlueskyResponse>().await else {
        return Vec::new();
    };
    parsed
        .actors
        .into_iter()
        .take(5)
        .filter_map(|actor| {
            if actor.did.is_empty() || actor.handle.is_empty() {
                return None;
            }
            let mut url = Url::parse("https://bsky.app/profile/").ok()?;
            url.path_segments_mut()
                .ok()?
                .pop_if_empty()
                .push(&actor.did);
            let name = actor
                .display_name
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| actor.handle.clone());
            Some(RawSearchResult {
                title: format!("[Bluesky Profile] {} (@{})", name, actor.handle),
                url: url.into(),
                snippet: actor.description.unwrap_or_default(),
                category: DorkCategory::SocialProfiles,
                dork_used: format!("Bluesky profile search: {}", query),
                engine: "Bluesky Public API".into(),
            })
        })
        .collect()
}

#[derive(Deserialize)]
struct DataCiteResponse {
    data: Vec<DataCiteRecord>,
}

#[derive(Deserialize)]
struct DataCiteRecord {
    attributes: DataCiteAttributes,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct DataCiteAttributes {
    doi: String,
    titles: Option<Vec<DataCiteTitle>>,
    creators: Option<Vec<DataCiteCreator>>,
    publication_year: Option<u32>,
}

#[derive(Deserialize)]
struct DataCiteTitle {
    title: String,
}

#[derive(Deserialize)]
struct DataCiteCreator {
    name: String,
}

fn normalize_name(name: &str) -> String {
    name.split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ")
}

pub(crate) fn datacite_query(target: &ScanTarget) -> Option<String> {
    let clauses: Vec<_> = target
        .exact_name_variants()
        .into_iter()
        .take(4)
        .filter(|name| !name.trim().is_empty())
        .map(|name| {
            format!(
                "creators.name:\"{}\"",
                name.replace('\\', "\\\\").replace('"', "\\\"")
            )
        })
        .collect();
    if clauses.is_empty() {
        None
    } else {
        Some(format!("({})", clauses.join(" OR ")))
    }
}

pub async fn sweep_datacite(client: &Client, target: &ScanTarget) -> Vec<RawSearchResult> {
    datacite_search(client, target, "https://api.datacite.org/dois").await
}

async fn datacite_search(
    client: &Client,
    target: &ScanTarget,
    endpoint: &str,
) -> Vec<RawSearchResult> {
    let Some(query) = datacite_query(target) else {
        return Vec::new();
    };
    let Ok(response) = client
        .get(endpoint)
        .query(&[("query", query.as_str()), ("page[size]", "5")])
        .send_checked()
        .await
    else {
        return Vec::new();
    };
    let Ok(parsed) = response.json::<DataCiteResponse>().await else {
        return Vec::new();
    };
    let names: Vec<_> = target
        .exact_name_variants()
        .iter()
        .map(|name| normalize_name(name))
        .collect();
    parsed
        .data
        .into_iter()
        .take(5)
        .filter_map(|record| {
            let attributes = record.attributes;
            let authors: Vec<_> = attributes
                .creators
                .unwrap_or_default()
                .into_iter()
                .map(|c| c.name)
                .collect();
            // Match one creator, rather than combining tokens from unrelated coauthors.
            if !authors
                .iter()
                .any(|name| names.contains(&normalize_name(name)))
            {
                return None;
            }
            if !attributes.doi.starts_with("10.") || !attributes.doi.contains('/') {
                return None;
            }
            let mut url = Url::parse("https://doi.org/").ok()?;
            url.set_path(&attributes.doi);
            let title = attributes
                .titles
                .unwrap_or_default()
                .into_iter()
                .map(|t| t.title)
                .find(|t| !t.trim().is_empty())
                .unwrap_or_else(|| attributes.doi.clone());
            let year = attributes
                .publication_year
                .map(|y| format!(" | Year: {}", y))
                .unwrap_or_default();
            Some(RawSearchResult {
                title: format!("[DataCite Research Record] {}", title),
                url: url.into(),
                snippet: format!("Creators: {}{}", authors.join("; "), year),
                category: DorkCategory::DocumentsAndFiles,
                dork_used: format!("DataCite creator search: {}", query),
                engine: "DataCite Public API".into(),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engines::providers::collect;
    use crate::models::LeakScope;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn target(name: &str) -> ScanTarget {
        ScanTarget {
            full_name: name.into(),
            aliases: Vec::new(),
            usernames: Vec::new(),
            context_keywords: Vec::new(),
            emails: Vec::new(),
            phones: Vec::new(),
            phone_country_code: String::new(),
            email_scope: LeakScope::TargetOnly,
            phone_scope: LeakScope::TargetOnly,
            auto_handles: false,
            strict_context: false,
        }
    }

    async fn fixture(status: u16, body: &'static str) -> (String, tokio::task::JoinHandle<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/api", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0; 1024];
            while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..n]);
            }
            let response = format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
            stream.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8(request).unwrap()
        });
        (url, task)
    }

    fn query_value(request: &str, name: &str) -> String {
        let path = request.split_whitespace().nth(1).unwrap();
        Url::parse(&format!("http://localhost{path}"))
            .unwrap()
            .query_pairs()
            .find(|(key, _)| key == name)
            .unwrap()
            .1
            .into_owned()
    }

    #[tokio::test]
    async fn bluesky_search_builds_stable_profile_links_and_handles_optional_fields() {
        let (url, request) = fixture(200, r#"{"actors":[
            {"did":"did:plc:example","handle":"jane.example","displayName":"Jane Doe","description":"Public bio"},
            {"did":"did:plc:second","handle":"another.example","displayName":null},
            {"did":"","handle":"invalid.example"}
        ]}"#).await;
        let (hits, warnings) =
            collect(bluesky_search(&Client::new(), &target("Jane Doe"), &url)).await;
        assert!(warnings.is_empty());
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].url, "https://bsky.app/profile/did:plc:example");
        assert_eq!(hits[0].snippet, "Public bio");
        assert!(hits[1].title.contains("another.example"));
        let request = request.await.unwrap();
        assert_eq!(query_value(&request, "q"), "Jane Doe");
        assert_eq!(query_value(&request, "limit"), "5");
    }

    #[tokio::test]
    async fn datacite_matches_one_creator_and_preserves_name_order_variants() {
        let (url,request) = fixture(200,r#"{"data":[
            {"attributes":{"doi":"10.1234/example","titles":[{"title":"Public dataset"}],"creators":[{"name":"Doe, Jane"}],"publicationYear":2025}},
            {"attributes":{"doi":"10.1234/unrelated","titles":null,"creators":[{"name":"Jane Smith"},{"name":"John Doe"}]}},
            {"attributes":{"doi":"10.1234/missing","titles":null,"creators":null}}
        ]}"#).await;
        let (hits, warnings) =
            collect(datacite_search(&Client::new(), &target("Jane Doe"), &url)).await;
        assert!(warnings.is_empty());
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].url, "https://doi.org/10.1234/example");
        assert!(hits[0].snippet.contains("Doe, Jane"));
        let request = request.await.unwrap();
        assert_eq!(
            query_value(&request, "query"),
            "(creators.name:\"Jane Doe\" OR creators.name:\"Doe Jane\")"
        );
        assert_eq!(query_value(&request, "page[size]"), "5");
    }

    #[tokio::test]
    async fn new_sources_report_refusals_and_invalid_payloads() {
        let client = Client::new();
        let (url, request) = fixture(429, "{}").await;
        let (hits, warnings) = collect(bluesky_search(&client, &target("Jane Doe"), &url)).await;
        assert!(hits.is_empty());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("429"));
        request.await.unwrap();
        let (url, request) = fixture(200, r#"{"error":"bad response"}"#).await;
        let (hits, warnings) = collect(datacite_search(&client, &target("Jane Doe"), &url)).await;
        assert!(hits.is_empty());
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("response format"));
        request.await.unwrap();
    }

    #[tokio::test]
    async fn empty_identity_does_not_send_email_or_phone_as_a_name() {
        let mut target = target("");
        target.emails.push("fixture@example.invalid".into());
        target.phones.push("0000000000".into());
        let (hits, warnings) = collect(async {
            let client = Client::new();
            let a = bluesky_search(&client, &target, "http://127.0.0.1:1/").await;
            let b = datacite_search(&client, &target, "http://127.0.0.1:1/").await;
            (a, b)
        })
        .await;
        assert!(hits.0.is_empty() && hits.1.is_empty());
        assert!(warnings.is_empty());
    }

    #[test]
    fn datacite_quotes_special_characters_and_supports_aliases() {
        let mut target = target("");
        target.aliases.push("Jane O\"Connor".into());
        let query = datacite_query(&target).unwrap();
        assert!(query.contains("creators.name:\"Jane O\\\"Connor\""));
        assert_eq!(normalize_name("Doe, Jane"), normalize_name("Doe Jane"));
    }
}

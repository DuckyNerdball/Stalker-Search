use crate::dorks::ScanTarget;
use crate::listener::is_scan_cancelled;
use crate::models::{
    AnalyzedFinding, DorkCategory, LeakScope, PiiLeakType, RawSearchResult, RiskLevel,
};
use futures::stream::{self, StreamExt};
use once_cell::sync::Lazy;
use regex::Regex;
use reqwest::Client;
use scraper::{Html, Selector};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use url::Url;

static EMAIL_REGEX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?i)(?:\b[a-z0-9._%+-]+|\*{2,})@[a-z0-9.-]+\.[a-z]{2,10}\b")
        .expect("Valid email regex")
});

static PHONE_CANDIDATE_REGEX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?:\+|00)?\d(?:[\s().-]{0,2}\d){6,14}").expect("Valid phone candidate regex")
});

static PHONE_REGEX: Lazy<Regex> = Lazy::new(|| {
    Regex::new(
        r"(?x)
        (?:
            # 1. Explicit +CC or 00CC country code (+91, +1, +44, +971, etc.) + 9 to 11 digits (grouped or contiguous)
            (?:\+\d{1,3}|00\d{1,3})[\s.-]?(?:\(?\d{2,5}\)?[\s.-]?){1,3}\d{3,6}
            |
            # 2. Country code 91 (without +) or 11-digit leading-0 before Indian 10-digit mobile (contiguous, 5-5, or 3-3-4)
            \b(?:0?91[\s.-]?|0[\s.-]?)?[6-9]\d{4}[\s.-]?\d{5}\b
            |
            \b(?:0?91[\s.-]?|0[\s.-]?)?[6-9]\d{2}[\s.-]\d{3}[\s.-]\d{4}\b
            |
            # 3. 11-digit phone numbers (e.g. 0 + 10 digits, 1 + 10 digits, or 11-digit mobile/landline leak)
            \b(?:0\d{10}|1[\s.-]?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}|[6-9]\d{10})\b
            |
            # 4. Standard formatted 10-digit numbers (xxx-xxx-xxxx / (xxx) xxx-xxxx)
            (?:\(\d{3}\)[\s.-]?\d{3}[\s.-]\d{4}|\b\d{3}[\s.-]\d{3}[\s.-]\d{4}\b)
        )
        ",
    )
    .expect("Valid phone regex")
});

static SENSITIVE_KEYWORDS: &[&str] = &[
    "resume",
    "curriculum vitae",
    "date of birth",
    "dob",
    "home address",
    "mailing address",
    "phone number",
    "mobile number",
    "contact info",
    "ssn",
    "passport",
];

static DOC_EXTENSIONS: &[&str] = &[".pdf", ".doc", ".docx", ".xls", ".xlsx", ".csv"];

static DATA_BROKER_DOMAINS: &[&str] = &[
    "zoominfo.com",
    "rocketreach.co",
    "apollo.io",
    "signalhire.com",
    "lusha.com",
    "contactout.com",
    "spokeo.com",
    "whitepages.com",
    "radaris.com",
    "truepeoplesearch.com",
];

/// Domains that require login or use aggressive anti-bot WAFs (e.g., ResearchGate, LinkedIn, Instagram, ZoomInfo).
/// We NEVER scrape these directly—we report the found link & search engine snippet directly so the
/// user's network never gets "Access is temporarily restricted".
static LOGIN_OR_WAF_PROTECTED_DOMAINS: &[&str] = &[
    "researchgate.net",
    "linkedin.com",
    "instagram.com",
    "facebook.com",
    "x.com",
    "twitter.com",
    "tiktok.com",
    "threads.net",
    "academia.edu",
    "quora.com",
    "pinterest.com",
    "medium.com",
    "glassdoor.com",
    "indeed.com",
    "sciencedirect.com",
    "ieeexplore.ieee.org",
    "springer.com",
    "zoominfo.com",
    "rocketreach.co",
    "signalhire.com",
    "lusha.com",
];

/// Returns true if a domain is known to require login or enforce strict anti-bot WAF rules.
pub fn is_login_or_waf_protected(domain: &str) -> bool {
    let d = domain.to_lowercase();
    LOGIN_OR_WAF_PROTECTED_DOMAINS
        .iter()
        .any(|protected| d == *protected || d.ends_with(&format!(".{}", protected)))
}

pub fn is_data_broker(domain: &str) -> bool {
    let d = domain.to_lowercase();
    DATA_BROKER_DOMAINS
        .iter()
        .any(|broker| d == *broker || d.ends_with(&format!(".{}", broker)))
}

/// Checks whether a search result genuinely references the FULL name (either `"Jane Doe"` or `"Doe Jane"` /
/// all name tokens present together / combined full-name handle), rejecting partial single-word hits
/// (like only `"Jane"` or only `"Doe"`).
pub fn matches_full_name_strict(
    title: &str,
    snippet: &str,
    url: &str,
    target: &ScanTarget,
) -> bool {
    let raw_combined = format!("{} {} {}", title, snippet, url).to_lowercase();
    // Normalize underscores, hyphens, dots, slashes, and punctuation into spaces so `_Surname`
    // is treated as a clean word boundary (since regex `\b` treats `_` as a word character!).
    let combined: String = raw_combined
        .chars()
        .map(|c| if c.is_alphanumeric() { c } else { ' ' })
        .collect();

    // Also strip common compound name suffixes attached directly to a first name
    // (e.g. "ArjunReddy" -> "Arjun", "RohanBabu" -> "Rohan")
    let decompounded = strip_attached_name_suffixes(&combined);

    // 1. Check exact forward or swapped full-name phrase with word boundaries ("jane doe", "doe jane")
    for variant in target.exact_name_variants() {
        let v_lower = variant.to_lowercase();
        if contains_whole_word(&combined, &v_lower) || contains_whole_word(&decompounded, &v_lower)
        {
            return true;
        }
    }

    if target
        .effective_usernames()
        .iter()
        .any(|h| identifier(&raw_combined, h, true))
    {
        return true;
    }

    for mat in EMAIL_REGEX.find_iter(&raw_combined) {
        if target.matches_target_email(mat.as_str()) {
            return true;
        }
    }

    // 4. Check explicit user-provided phone numbers (both with & without country code)
    let non_url_text = format!("{} {}", title, snippet);
    for mat in PHONE_CANDIDATE_REGEX.find_iter(&non_url_text) {
        let digits: String = mat
            .as_str()
            .chars()
            .filter(|c| c.is_ascii_digit())
            .collect();
        if target.matches_phone_digits(&digits) {
            return true;
        }
    }
    for url_num in url.split(|c: char| !c.is_ascii_digit()) {
        if target.matches_phone_digits(url_num) {
            return true;
        }
    }

    // 5. Check that ALL tokens of any full name or `--alias` appear as whole words in `combined` or `decompounded`
    for token_set in target.all_name_token_sets() {
        if token_set.len() >= 2 {
            let all_tokens_present = token_set.iter().all(|tok| {
                let t_lower = tok.to_lowercase();
                contains_whole_word(&combined, &t_lower)
                    || contains_whole_word(&decompounded, &t_lower)
            });
            if all_tokens_present {
                return true;
            }
        }
    }

    false
}

fn strip_attached_name_suffixes(text: &str) -> String {
    const SUFFIXES: &[&str] = &[
        "reddy", "rao", "kumar", "naidu", "babu", "sharma", "goud", "varma", "verma", "devi",
    ];
    let mut words = Vec::new();
    for w in text.split_whitespace() {
        words.push(w.to_string());
        for suf in SUFFIXES {
            if w.len() > suf.len() + 3 && w.ends_with(suf) {
                words.push(w[..w.len() - suf.len()].to_string());
            }
        }
    }
    words.join(" ")
}

fn contains_whole_word(haystack: &str, word: &str) -> bool {
    if word.is_empty() {
        return false;
    }
    let pattern = format!(r"\b{}\b", regex::escape(word));
    Regex::new(&pattern)
        .map(|re| re.is_match(haystack))
        .unwrap_or_else(|_| haystack.contains(word))
}

/// Intermediate grouped representation of a single canonical URL found across 1 or more dorks.
struct GroupedHit {
    canonical_url: String,
    domain: String,
    title: String,
    snippet: String,
    categories: Vec<DorkCategory>,
    dorks_matched: Vec<String>,
}

/// Normalizes a URL by stripping common tracking parameters and fragment identifiers.
pub fn normalize_url(raw_url: &str) -> (String, String) {
    if let Ok(mut parsed) = Url::parse(raw_url) {
        parsed.set_fragment(None);
        let domain = parsed.host_str().unwrap_or("unknown").to_lowercase();

        let clean_pairs: Vec<(String, String)> = parsed
            .query_pairs()
            .filter(|(k, _)| {
                let key = k.to_lowercase();
                !key.starts_with("utm_")
                    && key != "fbclid"
                    && key != "gclid"
                    && key != "ref"
                    && key != "source"
            })
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();

        if clean_pairs.is_empty() {
            parsed.set_query(None);
        } else {
            let mut serializer = url::form_urlencoded::Serializer::new(String::new());
            for (k, v) in clean_pairs {
                serializer.append_pair(&k, &v);
            }
            parsed.set_query(Some(&serializer.finish()));
        }

        let mut normalized = parsed.to_string();
        if normalized.ends_with('/') && parsed.path() == "/" {
            normalized.pop();
        }
        (normalized, domain)
    } else {
        (raw_url.to_string(), "unknown".to_string())
    }
}

/// Extracts the actual target domain from a `[Source: ...]` breadcrumb tag or title
/// when Google serves a signed-out `/goto?url=CAES...` encrypted redirect URL.
fn extract_cite_domain(snippet: &str, title: &str) -> Option<String> {
    if let Some(start_idx) = snippet.find("[Source: ") {
        let rest = &snippet[start_idx + "[Source: ".len()..];
        if let Some(end_idx) = rest.find(']') {
            let raw_source = rest[..end_idx].trim();
            for part in raw_source.split('|') {
                let token = part.trim();
                if token.contains('.') && !token.contains(' ') {
                    if let Ok(parsed) = Url::parse(token) {
                        if let Some(h) = parsed.host_str() {
                            return Some(h.to_lowercase());
                        }
                    }
                    let with_scheme = format!("https://{}", token);
                    if let Ok(parsed) = Url::parse(&with_scheme) {
                        if let Some(h) = parsed.host_str() {
                            return Some(h.to_lowercase());
                        }
                    }
                }
            }
        }
    }

    let combined = format!("{} {}", snippet, title).to_lowercase();
    for (kw, dom) in [
        ("linkedin", "linkedin.com"),
        ("instagram", "instagram.com"),
        ("facebook", "facebook.com"),
        ("github", "github.com"),
        ("youtube", "youtube.com"),
        ("reddit", "reddit.com"),
        ("quora", "quora.com"),
        ("medium", "medium.com"),
        ("researchgate", "researchgate.net"),
        ("academia.edu", "academia.edu"),
        ("pinterest", "pinterest.com"),
        ("threads", "threads.net"),
        ("tiktok", "tiktok.com"),
        ("scribd", "scribd.com"),
        ("twitter", "x.com"),
    ] {
        if combined.contains(kw) {
            return Some(dom.to_string());
        }
    }
    None
}

/// Filters out partial single-name hits, deduplicates URLs, safely skips login/WAF sites during
/// optional deep verification, and scores confidence & privacy risk.
pub async fn analyze_results(
    raw_results: Vec<RawSearchResult>,
    target: &ScanTarget,
    deep_verify: bool,
) -> Vec<AnalyzedFinding> {
    let mut grouped_map: HashMap<String, GroupedHit> = HashMap::new();

    for hit in raw_results {
        if !matches_full_name_strict(&hit.title, &hit.snippet, &hit.url, target)
        {
            continue;
        }

        let (canonical_url, mut domain) = normalize_url(&hit.url);
        if domain.contains("google.") && canonical_url.contains("/goto?") {
            if let Some(real_domain) = extract_cite_domain(&hit.snippet, &hit.title) {
                domain = real_domain;
            }
        }
        let entry = grouped_map
            .entry(canonical_url.clone())
            .or_insert_with(|| GroupedHit {
                canonical_url,
                domain,
                title: hit.title.clone(),
                snippet: hit.snippet.clone(),
                categories: Vec::new(),
                dorks_matched: Vec::new(),
            });

        if !entry.categories.contains(&hit.category) {
            entry.categories.push(hit.category);
        }
        if !entry.dorks_matched.contains(&hit.dork_used) {
            entry.dorks_matched.push(hit.dork_used);
        }
        // Merge rich snippets (e.g. FAQ phone/email answers) for the same URL
        if !hit.snippet.is_empty() && !entry.snippet.contains(&hit.snippet) {
            if entry.snippet.is_empty() {
                entry.snippet = hit.snippet;
            } else {
                entry.snippet = format!("{} | {}", entry.snippet, hit.snippet);
            }
        }
    }

    let grouped_hits: Vec<GroupedHit> = grouped_map.into_values().collect();
    let semaphore = Arc::new(Semaphore::new(2));
    let target_arc = Arc::new(target.clone());

    let mut findings: Vec<AnalyzedFinding> = stream::iter(grouped_hits)
        .map(|hit| {
            let sem = Arc::clone(&semaphore);
            let target_ref = Arc::clone(&target_arc);
            async move { evaluate_single_hit(hit, &target_ref, deep_verify, &sem).await }
        })
        .buffer_unordered(2)
        .collect()
        .await;

    if deep_verify {
        let initial = findings.len();
        findings.retain(|finding| finding.page_verified);
        if initial > findings.len() {
            let count = initial - findings.len();
            crate::engines::providers::source_failed(
                "verification",
                &format!("{count} pages omitted because they were skipped, unavailable or had no confirmed match"),
            );
        }
    }

    if target.strict_context {
        findings.retain(|f| {
            f.matched_context.iter().any(|m| {
                m.starts_with("Target Email:")
                    || m.starts_with("Target Phone:")
                    || target
                        .context_keywords
                        .iter()
                        .any(|ctx| m.eq_ignore_ascii_case(ctx))
                    || target
                        .usernames
                        .iter()
                        .any(|u| m.eq_ignore_ascii_case(&format!("@{u}")))
            })
        });
    }

    findings.sort_by(|a, b| {
        b.risk_level.cmp(&a.risk_level).then_with(|| {
            b.confidence
                .partial_cmp(&a.confidence)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    });

    findings
}

async fn evaluate_single_hit(
    hit: GroupedHit,
    target: &ScanTarget,
    deep_verify: bool,
    semaphore: &Semaphore,
) -> AnalyzedFinding {
    let mut inspect_text = format!("{} {} {}", hit.title, hit.snippet, hit.canonical_url);
    let mut page_verified = false;

    let url_lower = hit.canonical_url.to_lowercase();
    let is_binary_doc = DOC_EXTENSIONS.iter().any(|ext| url_lower.ends_with(ext));
    let is_protected = is_login_or_waf_protected(&hit.domain) || url_lower.contains("/goto?");
    let is_broker = is_data_broker(&hit.domain);

    if deep_verify && !is_binary_doc && !is_protected && !is_scan_cancelled() {
        if let Ok(_permit) = semaphore.acquire().await {
            if !is_scan_cancelled() {
                let page_body = crate::listener::cancel_on_stop(async {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    tokio::time::timeout(
                        Duration::from_secs(7),
                        fetch_visible_text_safely(&hit.canonical_url),
                    )
                    .await
                    .ok()
                    .flatten()
                })
                .await
                .flatten();
                if let Some(page_body) = page_body {
                    if let Some(window) = verified_window(&page_body, target) {
                        page_verified = true;
                        inspect_text = window;
                    }
                }
            }
        }
    }

    let inspect_lower = inspect_text.to_lowercase();
    let mut pii_leaks_set: HashSet<PiiLeakType> = HashSet::new();
    let mut matched_context = Vec::new();
    let mut target_pii_matched = false;

    if is_broker {
        pii_leaks_set.insert(PiiLeakType::SensitiveKeyword(
            "Data Broker Profile".to_string(),
        ));
    }

    for ext in DOC_EXTENSIONS {
        if url_lower.contains(ext) {
            pii_leaks_set.insert(PiiLeakType::DocumentFile(ext.to_string()));
        }
    }

    // --- Email Leak Detection (respecting `target.email_scope`) ---
    let mut seen_emails: HashSet<String> = HashSet::new();
    for mat in EMAIL_REGEX.find_iter(&inspect_text) {
        let email = mat.as_str().to_lowercase();
        if email.ends_with(".png")
            || email.ends_with(".jpg")
            || email.ends_with(".svg")
            || email.ends_with("users.noreply.github.com")
            || email.starts_with("noreply@")
            || email.starts_with("npm-oidc-no-reply@")
        {
            continue;
        }

        if target.matches_target_email(&email) {
            target_pii_matched = true;
            if seen_emails.insert(email.clone()) {
                pii_leaks_set.insert(PiiLeakType::Email(email.clone()));
            }
            let badge = format!("Target Email: {}", email);
            if !matched_context.contains(&badge) {
                matched_context.push(badge);
            }
        } else if target.email_scope == LeakScope::AllAssociated {
            if seen_emails.insert(email.clone()) {
                pii_leaks_set.insert(PiiLeakType::Email(email));
            }
        }
    }

    // --- Phone Leak Detection (respecting `target.phone_scope` & Country Code) ---
    let text_without_url = inspect_text.replace(&hit.canonical_url, " ");
    let mut seen_phone_digits: HashSet<String> = HashSet::new();

    for mat in PHONE_CANDIDATE_REGEX.find_iter(&text_without_url) {
        let cand_str = mat.as_str().trim();
        let cand_digits: String = cand_str.chars().filter(|c| c.is_ascii_digit()).collect();
        if target.matches_phone_digits(&cand_digits) {
            target_pii_matched = true;
            if seen_phone_digits.insert(cand_digits) {
                pii_leaks_set.insert(PiiLeakType::Phone(cand_str.to_string()));
            }
            if !matched_context
                .iter()
                .any(|m| m.starts_with("Target Phone:"))
            {
                matched_context.push(format!("Target Phone: {}", cand_str));
            }
        }
    }

    for url_num in hit.canonical_url.split(|c: char| !c.is_ascii_digit()) {
        if !deep_verify && target.matches_phone_digits(url_num) {
            target_pii_matched = true;
            if seen_phone_digits.insert(url_num.to_string()) {
                pii_leaks_set.insert(PiiLeakType::Phone(url_num.to_string()));
            }
            if !matched_context
                .iter()
                .any(|m| m.starts_with("Target Phone:"))
            {
                matched_context.push(format!("Target Phone: {}", url_num));
            }
        }
    }

    if target.phone_scope == LeakScope::AllAssociated {
        for mat in PHONE_REGEX.find_iter(&text_without_url) {
            let candidate = mat.as_str().trim();
            let cand_digits: String = candidate.chars().filter(|c| c.is_ascii_digit()).collect();
            if (10..=13).contains(&cand_digits.len()) && seen_phone_digits.insert(cand_digits) {
                pii_leaks_set.insert(PiiLeakType::Phone(candidate.to_string()));
            }
        }
    }

    for kw in SENSITIVE_KEYWORDS {
        if inspect_lower.contains(kw) {
            pii_leaks_set.insert(PiiLeakType::SensitiveKeyword((*kw).to_string()));
        }
    }

    let mut context_kw_hits = 0usize;
    for ctx in &target.context_keywords {
        if !ctx.trim().is_empty() && inspect_lower.contains(&ctx.to_lowercase()) {
            matched_context.push(ctx.clone());
            context_kw_hits += 1;
        }
    }

    let effective_handles = target.effective_usernames();
    let mut handle_matched = false;
    for handle in &effective_handles {
        if identifier(&inspect_lower, handle, true) {
            handle_matched = true;
            let badge = format!("@{}", handle);
            if !matched_context.contains(&badge) {
                matched_context.push(badge);
            }
        }
    }

    let variants = target.exact_name_variants();
    let exact_phrase_matched = variants
        .iter()
        .any(|v| identifier(&inspect_lower, v, false));
    for alt_v in variants.iter().skip(1) {
        if identifier(&inspect_lower, alt_v, false) {
            matched_context.push(format!("Variant: \"{}\"", alt_v));
        }
    }

    if is_protected {
        matched_context.push("SERP Link (Login/WAF skipped)".to_string());
    }

    let mut confidence: f32 = 0.45;
    if exact_phrase_matched {
        confidence += 0.25;
    }
    if handle_matched {
        confidence += 0.15;
    }
    if context_kw_hits > 0 {
        confidence += (context_kw_hits as f32 * 0.22).min(0.35);
    }
    if target_pii_matched {
        confidence = 0.99;
    }
    if page_verified {
        confidence += 0.08;
    }
    confidence = confidence.clamp(0.40, 0.99);

    let pii_leaks: Vec<PiiLeakType> = pii_leaks_set.into_iter().collect();

    let risk_level = if !pii_leaks.is_empty()
        || is_broker
        || hit.categories.contains(&DorkCategory::DocumentsAndFiles)
    {
        RiskLevel::High
    } else if hit.categories.contains(&DorkCategory::ContactAndPii)
        || hit.categories.contains(&DorkCategory::SocialProfiles)
        || hit.categories.contains(&DorkCategory::CodeAndTech)
        || confidence >= 0.75
    {
        RiskLevel::Medium
    } else {
        RiskLevel::Low
    };

    let (remediation_advice, remediation_url) =
        build_remediation_guidance(&hit.domain, &risk_level, &pii_leaks);

    AnalyzedFinding {
        url: hit.canonical_url,
        domain: hit.domain,
        title: hit.title,
        snippet: hit.snippet,
        categories: hit.categories,
        dorks_matched: hit.dorks_matched,
        confidence,
        risk_level,
        pii_leaks,
        matched_context,
        page_verified,
        remediation_advice,
        remediation_url,
    }
}

fn identifier(lower: &str, value: &str, handle: bool) -> bool {
    identifier_span(lower, value, handle).is_some()
}

fn identifier_span(lower: &str, value: &str, handle: bool) -> Option<(usize, usize)> {
    let value = value.trim().trim_start_matches('@').to_lowercase();
    if value.is_empty() {
        return None;
    }
    let part = |c: char| {
        c.is_alphanumeric()
            || matches!(c, '_' | '-' | '’' | '\'')
            || (handle && matches!(c, '.' | '+' | '%'))
    };
    lower
        .match_indices(&value)
        .find(|&(i, m)| {
            let before = lower[..i].chars().next_back();
            let after = &lower[i + m.len()..];
            !before.is_some_and(part)
                && !after.starts_with('@')
                && (!after.chars().next().is_some_and(part)
                    || (after.starts_with('.')
                        && after[1..].chars().next().is_none_or(char::is_whitespace)))
        })
        .map(|(i, m)| (i, i + m.len()))
}

// Limit leak scoring to the vicinity of live evidence, never a stale snippet.
fn verified_window(body: &str, target: &ScanTarget) -> Option<String> {
    let lower = body.to_lowercase();
    let email = EMAIL_REGEX
        .find_iter(&lower)
        .find(|m| target.matches_target_email(m.as_str()));
    let phone = PHONE_CANDIDATE_REGEX.find_iter(&lower).find(|m| {
        target.matches_phone_digits(
            &m.as_str()
                .chars()
                .filter(char::is_ascii_digit)
                .collect::<String>(),
        )
    });
    let (start, end) = if let Some(m) = email.or(phone) {
        (m.start(), m.end())
    } else {
        target
            .exact_name_variants()
            .iter()
            .map(|v| (v, false))
            .chain(target.usernames.iter().map(|v| (v, true)))
            .find_map(|(v, handle)| identifier_span(&lower, v, handle))?
    };
    let left = lower.ceil_char_boundary(start.saturating_sub(500));
    let right = lower.floor_char_boundary((end + 500).min(lower.len()));
    Some(lower[left..right].to_owned())
}

#[cfg(test)]
fn verifies_identity(body: &str, target: &ScanTarget) -> bool {
    verified_window(body, target).is_some()
}

fn public_address(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr::*;
    match ip {
        V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !(ip.is_private()
                || ip.is_loopback()
                || ip.is_link_local()
                || ip.is_documentation()
                || a == 0
                || a >= 224
                || (a == 100 && (64..128).contains(&b))
                || (a == 198 && matches!(b, 18 | 19))
                || (a == 192 && matches!((b, c), (0, 0) | (88, 99))))
        }
        V6(ip) => {
            let [a, b, ..] = ip.segments();
            (0x2000..0x4000).contains(&a)
                && a != 0x2002
                && !(a == 0x2001 && (b < 0x200 || b == 0xdb8))
                && !(a == 0x3fff && b < 0x1000)
        }
    }
}

async fn fetch_visible_text_safely(raw: &str) -> Option<String> {
    let url = Url::parse(raw).ok()?;
    if !matches!(url.scheme(), "http" | "https")
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    let port = url.port_or_known_default()?;
    let host = url.host()?;
    let mut builder = Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none());
    match host {
        url::Host::Domain(name) => {
            let addrs: Vec<_> = tokio::net::lookup_host((name, port)).await.ok()?.collect();
            if addrs.is_empty() || addrs.iter().any(|a| !public_address(a.ip())) {
                return None;
            }
            // Pin the validated addresses so the connector never does a second lookup.
            builder = builder.resolve_to_addrs(name, &addrs);
        }
        url::Host::Ipv4(ip) if public_address(ip.into()) => (),
        url::Host::Ipv6(ip) if public_address(ip.into()) => (),
        _ => return None,
    }
    let resp = builder.build().ok()?.get(url).send().await.ok()?;
    visible_text(resp).await
}

async fn visible_text(resp: reqwest::Response) -> Option<String> {
    if !resp.status().is_success() {
        return None;
    }
    let content_type = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if !content_type.contains("text/html") && !content_type.contains("text/plain") {
        return None;
    }

    let bytes = crate::engines::providers::bounded_body(resp, 1024 * 1024)
        .await
        .ok()?;
    let html_str = String::from_utf8_lossy(&bytes);
    let lower_check = html_str.to_lowercase();
    if lower_check.contains("access is temporarily restricted")
        || lower_check.contains("just a moment...")
        || lower_check.contains("attention required! | cloudflare")
        || lower_check.contains("verify you are human")
    {
        return None;
    }

    let document = Html::parse_document(&html_str);
    let body_selector = Selector::parse("body").ok()?;

    let mut text = String::new();
    if let Some(body) = document.select(&body_selector).next() {
        for piece in body.text() {
            let trimmed = piece.trim();
            if !trimmed.is_empty() {
                text.push_str(trimmed);
                text.push(' ');
            }
            if text.len() > 20_000 {
                break;
            }
        }
    }
    Some(text)
}

fn build_remediation_guidance(
    domain: &str,
    risk: &RiskLevel,
    leaks: &[PiiLeakType],
) -> (String, Option<String>) {
    if domain.contains("calendar.google.com") {
        (
            "CRITICAL: Your Google Calendar is publicly readable! Open Google Calendar Settings > Access permissions for events and uncheck 'Make available to public'.".to_string(),
            Some("https://calendar.google.com/calendar/u/0/r/settings".to_string()),
        )
    } else if domain.contains("gravatar.com") {
        (
            "Review or hide your public Gravatar profile, linked social accounts, and avatar at Gravatar Profile Settings.".to_string(),
            Some("https://gravatar.com/profile".to_string()),
        )
    } else if domain.contains("zoominfo.com") {
        (
            "Submit a ZoomInfo Data Broker Removal Request to delete your exposed business email, phone number, and employment profile.".to_string(),
            Some("https://www.zoominfo.com/about-zoominfo/privacy-manage-profile".to_string()),
        )
    } else if domain.contains("rocketreach.co") {
        (
            "Request removal of your contact profile from RocketReach's database.".to_string(),
            Some("https://rocketreach.co/remove".to_string()),
        )
    } else if domain.contains("linkedin.com") {
        (
            "Adjust LinkedIn Public Profile Visibility or hide off-LinkedIn search indexing in Settings > Visibility.".to_string(),
            Some("https://www.linkedin.com/mypreferences/d/settings/edit-public-profile".to_string()),
        )
    } else if domain.contains("researchgate.net") {
        (
            "Adjust ResearchGate profile privacy & search engine indexing in Account Settings > Privacy.".to_string(),
            Some("https://www.researchgate.net/account.PrivacySettings.html".to_string()),
        )
    } else if domain.contains("github.com") || domain.contains("gist.github.com") {
        (
            "Enable 'Keep my email addresses private' in GitHub Email Settings and audit public repositories/gists.".to_string(),
            Some("https://github.com/settings/emails".to_string()),
        )
    } else if domain.contains("x.com") || domain.contains("twitter.com") {
        (
            "Protect your posts (private account) or delete old posts/accounts via X Privacy & Safety settings.".to_string(),
            Some("https://x.com/settings/audience_and_tagging".to_string()),
        )
    } else if domain.contains("reddit.com") {
        (
            "Disable 'Show up in search results' in Reddit Safety & Privacy settings and redact identifying comments.".to_string(),
            Some("https://www.reddit.com/settings/privacy".to_string()),
        )
    } else if domain.contains("instagram.com") || domain.contains("facebook.com") {
        (
            "Switch profile to Private and disable external search engine indexing in Meta Accounts Center.".to_string(),
            Some("https://accountscenter.meta.com/privacy".to_string()),
        )
    } else if domain.contains("pastebin.com") {
        (
            "Submit a Pastebin Abuse / PII Takedown Report if this paste leaks your personal contact info.".to_string(),
            Some("https://pastebin.com/contact".to_string()),
        )
    } else if *risk == RiskLevel::High || !leaks.is_empty() {
        (
            "Contact the site webmaster to remove exposed PII/documents, then request Google Personal Content Removal.".to_string(),
            Some("https://support.google.com/websearch/troubleshooter/9685456".to_string()),
        )
    } else {
        (
            "Review the page; if content is already deleted on the host, use Google's Remove Outdated Content tool.".to_string(),
            Some("https://search.google.com/search-console/remove-outdated-content".to_string()),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn companion_query_alone_is_not_identity_evidence() {
        let target = ScanTarget {
            full_name: String::new(),
            aliases: vec![],
            usernames: vec![],
            context_keywords: vec![],
            emails: vec!["jane@example.com".into(), "second@example.org".into()],
            phones: vec!["9876543210".into()],
            phone_country_code: "+91".into(),
            email_scope: LeakScope::TargetOnly,
            phone_scope: LeakScope::TargetOnly,
            auto_handles: false,
            strict_context: false,
        };
        let mut hit = RawSearchResult {
            title: "Directory".into(),
            url: "https://example.org/contact".into(),
            snippet: "xjane@example.com and jane@example.com.attacker.test".into(),
            engine: "Browser Companion Bridge".into(),
            category: DorkCategory::GeneralMentions,
            dork_used: "Companion Browser Sync (\"jane@example.com\")".into(),
        };
        assert!(analyze_results(vec![hit.clone()], &target, false).await.is_empty());
        hit.dork_used = "Companion Browser Sync (\"9876543210\")".into();
        hit.snippet = "Unrelated listing".into();
        assert!(analyze_results(vec![hit.clone()], &target, false).await.is_empty());
        hit.dork_used = "Companion Browser Sync (\"second@example.org\")".into();
        hit.snippet = "second@example.org".into();
        let results = analyze_results(vec![hit], &target, false).await;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].pii_leaks, vec![PiiLeakType::Email("second@example.org".into())]);
    }

    #[test]
    fn test_normalize_url_strips_tracking() {
        let (clean, domain) = normalize_url(
            "https://www.linkedin.com/in/johndoe?utm_source=google&fbclid=12345&id=42#bio",
        );
        assert_eq!(domain, "www.linkedin.com");
        assert_eq!(clean, "https://www.linkedin.com/in/johndoe?id=42");
    }

    #[test]
    fn test_matches_full_name_strict_rejects_partial_and_accepts_swapped() {
        let target = ScanTarget {
            full_name: "Jane Doe".to_string(),
            aliases: vec!["J. Doe".to_string()],
            usernames: vec![],
            context_keywords: vec![],
            emails: vec!["jane.personal@gmail.com".to_string()],
            phones: vec!["9876543210".to_string()],
            phone_country_code: "+91".to_string(),
            email_scope: LeakScope::TargetOnly,
            phone_scope: LeakScope::TargetOnly,
            auto_handles: true,
            strict_context: false,
        };

        assert!(matches_full_name_strict(
            "Jane Doe - Software Engineer",
            "Profile of Jane Doe",
            "https://example.com/profile",
            &target
        ));

        assert!(matches_full_name_strict(
            "Author Roster: Doe Jane",
            "Published paper",
            "https://example.com/roster",
            &target
        ));
        assert!(matches_full_name_strict(
            "Contact Directory",
            "Call +91-9876543210 for inquiries",
            "https://example.com/contact",
            &target
        ));

        assert!(!matches_full_name_strict(
            "Jane - Wikipedia",
            "Jane is a popular first name",
            "https://en.wikipedia.org/wiki/Jane",
            &target
        ));
    }

    #[test]
    fn test_protected_domains_are_detected() {
        assert!(is_login_or_waf_protected("www.researchgate.net"));
        assert!(is_login_or_waf_protected("in.linkedin.com"));
        assert!(is_login_or_waf_protected("www.instagram.com"));
        assert!(is_login_or_waf_protected("www.zoominfo.com"));
        assert!(!is_login_or_waf_protected("oldlinux.org"));
    }

    #[test]
    fn test_phone_regex_tracks_10_11_and_country_code_numbers() {
        let sample = "Contacts: 9876543210, 09876543210, 98765432109, +91 9876543210, +91-98765-43210, +919876543210, 919876543210, +1 (555) 234-5678";
        let matched: Vec<String> = PHONE_REGEX
            .find_iter(sample)
            .map(|m| m.as_str().trim().to_string())
            .collect();
        assert!(matched.contains(&"9876543210".to_string()));
        assert!(matched.contains(&"09876543210".to_string()));
        assert!(matched.contains(&"98765432109".to_string()));
        assert!(matched.contains(&"+91 9876543210".to_string()));
        assert!(matched.contains(&"+91-98765-43210".to_string()));
        assert!(matched.contains(&"+919876543210".to_string()));
        assert!(matched.contains(&"919876543210".to_string()));
    }

    #[tokio::test]
    async fn test_leak_scope_target_only_vs_all_associated() {
        let raw_hit = RawSearchResult {
            title: "Jane Doe - Department Roster".to_string(),
            url: "https://example.edu/roster".to_string(),
            snippet: "Jane Doe | Email: janedoe@gmail.com | Alt: colleague@gmail.com | Mobile: +44 9876543210 | Office: +44 7700900123".to_string(),
            dork_used: "\"Jane Doe\"".to_string(),
            category: DorkCategory::GeneralMentions,
            engine: "Test".to_string(),
        };

        let target_strict = ScanTarget {
            full_name: "Jane Doe".to_string(),
            aliases: vec![],
            usernames: vec![],
            context_keywords: vec![],
            emails: vec!["jane.doe@gmail.com".to_string()],
            phones: vec!["9876543210".to_string()],
            phone_country_code: "+44".to_string(),
            email_scope: LeakScope::TargetOnly,
            phone_scope: LeakScope::TargetOnly,
            auto_handles: false,
            strict_context: false,
        };

        let strict_findings = analyze_results(vec![raw_hit.clone()], &target_strict, false).await;
        assert_eq!(strict_findings.len(), 1);
        let leaks = &strict_findings[0].pii_leaks;
        assert!(leaks.contains(&PiiLeakType::Email("janedoe@gmail.com".to_string())));
        assert!(!leaks.contains(&PiiLeakType::Email("colleague@gmail.com".to_string())));
        assert!(leaks.contains(&PiiLeakType::Phone("+44 9876543210".to_string())));
        assert!(!leaks.contains(&PiiLeakType::Phone("+44 7700900123".to_string())));

        let mut target_all = target_strict.clone();
        target_all.email_scope = LeakScope::AllAssociated;
        target_all.phone_scope = LeakScope::AllAssociated;

        let all_findings = analyze_results(vec![raw_hit], &target_all, false).await;
        assert_eq!(all_findings.len(), 1);
        let all_leaks = &all_findings[0].pii_leaks;
        assert!(all_leaks.contains(&PiiLeakType::Email("janedoe@gmail.com".to_string())));
        assert!(all_leaks.contains(&PiiLeakType::Email("colleague@gmail.com".to_string())));
        assert!(all_leaks.contains(&PiiLeakType::Phone("+44 9876543210".to_string())));
        assert!(all_leaks.contains(&PiiLeakType::Phone("+44 7700900123".to_string())));
    }

    #[test]
    fn blocks_nonpublic_destinations() {
        for ip in [
            "127.0.0.1",
            "169.254.169.254",
            "192.168.1.1",
            "100.64.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "fc00::1",
            "fe80::1",
            "2002:7f00:1::",
        ] {
            assert!(!public_address(ip.parse().unwrap()), "{ip}");
        }
        assert!(public_address("1.1.1.1".parse().unwrap()));
    }

    #[tokio::test]
    async fn complete_identifiers_and_strict_context() {
        let mut target = ScanTarget {
            full_name: String::new(),
            aliases: vec![],
            usernames: vec!["jane".into()],
            context_keywords: vec!["unrelated".into()],
            emails: vec!["jane@example.com".into()],
            phones: vec!["9876543210".into()],
            phone_country_code: "+91".into(),
            email_scope: LeakScope::TargetOnly,
            phone_scope: LeakScope::TargetOnly,
            auto_handles: false,
            strict_context: true,
        };
        for text in [
            "xjane@example.com",
            "jane@example.com.attacker.test",
            "janedoe2",
            "xjane",
            "jane_1",
            "jane.smith",
        ] {
            assert!(!matches_full_name_strict(text, "", "", &target), "{text}");
            assert!(!verifies_identity(text, &target));
        }
        assert!(verifies_identity("+91 98765 43210", &target));
        let hit = RawSearchResult {
            title: "@jane".into(),
            url: "http://127.0.0.1/profile".into(),
            snippet: String::new(),
            engine: "fixture".into(),
            category: DorkCategory::GeneralMentions,
            dork_used: String::new(),
        };
        assert_eq!(
            analyze_results(vec![hit.clone()], &target, false)
                .await
                .len(),
            1
        );
        assert!(analyze_results(vec![hit], &target, true).await.is_empty());
        target.full_name = "Jane Doe".into();
        target.usernames.clear();
        assert!(!verifies_identity("Jane Doe-Smith", &target));
        assert!(!verifies_identity("Jane Doe2", &target));
        assert!(verifies_identity("Doe Jane.", &target));
    }

    #[tokio::test]
    async fn redirects_errors_and_challenges_are_not_live_evidence() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        for (status, body) in [
            (302, "Jane Doe"),
            (404, "Jane Doe"),
            (200, "Verify you are human"),
        ] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                socket.read(&mut [0; 4096]).await.unwrap();
                socket.write_all(format!("HTTP/1.1 {status} Fixture\r\nLocation: http://127.0.0.1/\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
            });
            let client = Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap();
            assert!(visible_text(client.get(url).send().await.unwrap())
                .await
                .is_none());
        }
    }
}

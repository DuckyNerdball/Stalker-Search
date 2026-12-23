use crate::models::{DorkCategory, DorkQuery, LeakScope};

/// Parameters describing the person auditing their own digital footprint.
/// Supports searching by Name, Aliases, Email, Phone Number, Username, or any combination.
#[derive(Debug, Clone)]
pub struct ScanTarget {
    pub full_name: String,
    pub aliases: Vec<String>,
    pub usernames: Vec<String>,
    pub context_keywords: Vec<String>,
    pub emails: Vec<String>,
    pub phones: Vec<String>,
    pub phone_country_code: String,
    pub email_scope: LeakScope,
    pub phone_scope: LeakScope,
    pub auto_handles: bool,
    pub strict_context: bool,
}

impl ScanTarget {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.strict_context || !self.context_keywords.is_empty(),
            "Strict context requires at least one context keyword."
        );
        for value in [&self.full_name, &self.phone_country_code]
            .into_iter()
            .chain(&self.aliases)
            .chain(&self.usernames)
            .chain(&self.emails)
            .chain(&self.phones)
            .chain(&self.context_keywords)
        {
            anyhow::ensure!(
                !value
                    .chars()
                    .any(|c| c.is_control() || matches!(c, '"' | '\\')),
                "Search fields cannot contain quotes, backslashes or control characters."
            );
        }
        Ok(())
    }

    /// Human-readable label for the scan target (Name, Email, Phone, or Username).
    pub fn display_label(&self) -> String {
        let mut parts = Vec::new();
        if !self.full_name.trim().is_empty() {
            parts.push(self.full_name.trim().to_string());
        }
        if !self.aliases.is_empty() {
            parts.push(format!("aka {}", self.aliases.join(", ")));
        }
        if !self.emails.is_empty() {
            parts.push(format!("email: {}", self.emails.join(", ")));
        }
        if !self.phones.is_empty() {
            parts.push(format!("phone: {}", self.phones.join(", ")));
        }
        if parts.is_empty() && !self.usernames.is_empty() {
            parts.push(format!("@{}", self.usernames.join(", @")));
        }
        if parts.is_empty() {
            "Unknown Target".to_string()
        } else {
            parts.join(" | ")
        }
    }

    /// Returns cleaned word tokens of the primary full name (e.g., "Jane Doe" -> `["jane", "doe"]`).
    pub fn name_tokens(&self) -> Vec<String> {
        Self::tokenize_name(&self.full_name)
    }

    pub fn tokenize_name(name: &str) -> Vec<String> {
        name.split_whitespace()
            .map(|s| {
                s.chars()
                    .filter(|c| c.is_alphanumeric())
                    .collect::<String>()
            })
            .filter(|s| !s.is_empty())
            .collect()
    }

    /// Returns all token sets across `full_name` and `aliases`.
    pub fn all_name_token_sets(&self) -> Vec<Vec<String>> {
        let mut sets = Vec::new();
        let primary = self.name_tokens();
        if !primary.is_empty() {
            sets.push(primary);
        }
        for alias in &self.aliases {
            let toks = Self::tokenize_name(alias);
            if !toks.is_empty() {
                sets.push(toks);
            }
        }
        sets
    }

    /// Returns the exact forward name (`"Jane Doe"`), swapped name order (`"Doe Jane"`),
    /// and all forward + swapped variations of any `--alias` names!
    pub fn exact_name_variants(&self) -> Vec<String> {
        let mut variants = Vec::new();
        let mut all_names = Vec::new();
        if !self.full_name.trim().is_empty() {
            all_names.push(self.full_name.trim().to_string());
        }
        for a in &self.aliases {
            if !a.trim().is_empty() {
                all_names.push(a.trim().to_string());
            }
        }

        for raw_name in all_names {
            if !variants.iter().any(|v: &String| v.eq_ignore_ascii_case(&raw_name)) {
                variants.push(raw_name.clone());
            }
            let tokens: Vec<&str> = raw_name.split_whitespace().collect();
            if tokens.len() >= 2 {
                let mut reversed = tokens.clone();
                reversed.reverse();
                let swapped = reversed.join(" ");
                if !variants.iter().any(|v| v.eq_ignore_ascii_case(&swapped)) {
                    variants.push(swapped);
                }

                if tokens.len() > 2 {
                    let last = tokens[tokens.len() - 1];
                    let rest = tokens[..tokens.len() - 1].join(" ");
                    let last_first = format!("{} {}", last, rest);
                    if !variants.iter().any(|v| v.eq_ignore_ascii_case(&last_first)) {
                        variants.push(last_first);
                    }
                }
            }
        }

        variants
    }

    /// Formats the strict full-name boolean clause: `("Jane Doe" OR "Doe Jane")`.
    pub fn strict_name_clause(&self) -> String {
        let variants = self.exact_name_variants();
        if variants.is_empty() {
            if let Some(email) = self.emails.first() {
                return format!("\"{}\"", email.trim());
            }
            if let Some(phone) = self.phones.first() {
                return format!("\"{}\"", phone.trim());
            }
            if let Some(u) = self.usernames.first() {
                return format!("\"{}\"", u.trim());
            }
            return String::new();
        }
        if variants.len() == 1 {
            format!("\"{}\"", variants[0])
        } else {
            let quoted: Vec<String> = variants
                .iter()
                .take(4)
                .map(|v| format!("\"{}\"", v))
                .collect();
            format!("({})", quoted.join(" OR "))
        }
    }

    /// Returns the clean digits of the selected country code (e.g. `"+91"` -> `"91"`, `"+353"` -> `"353"`),
    /// or an empty string if `"none"` / empty ("No Country Code") was selected.
    pub fn country_code_digits(&self) -> String {
        let trimmed = self.phone_country_code.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("none") {
            return String::new();
        }
        trimmed.chars().filter(|c| c.is_ascii_digit()).collect()
    }

    /// Extracts `(effective_cc_digits, national_digits, raw_digits)` for a single user-supplied phone string.
    /// If `"none"` (no country code) was selected, keeps `effective_cc` empty and searches without country code.
    fn parse_phone_parts(&self, raw_phone: &str) -> Option<(String, String, String)> {
        let trimmed = raw_phone.trim();
        let raw_digits: String = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
        if raw_digits.len() < 7 {
            return None;
        }

        let selected_cc = self.country_code_digits();
        if selected_cc.is_empty() {
            let mut nat = raw_digits.as_str();
            if nat.starts_with('0') && nat.len() >= 11 {
                nat = &nat[1..];
            }
            return Some((String::new(), nat.to_string(), raw_digits));
        }

        let mut effective_cc = selected_cc.clone();

        // If user explicitly typed `+<cc> ...` with a different country code, respect that prefix too
        if trimmed.starts_with('+') && !raw_digits.starts_with(&selected_cc) {
            let explicit_prefix: String = trimmed[1..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .collect();
            if (1..=4).contains(&explicit_prefix.len()) && raw_digits.len() > explicit_prefix.len() + 6 {
                effective_cc = explicit_prefix;
            }
        }

        let mut nat = raw_digits.as_str();
        if nat.starts_with("00")
            && nat.len() >= 2 + effective_cc.len() + 7
            && nat[2..].starts_with(&effective_cc)
        {
            nat = &nat[2 + effective_cc.len()..];
        } else if effective_cc == "1" {
            if nat.len() == 11 && nat.starts_with('1') {
                nat = &nat[1..];
            }
        } else if nat.starts_with(&effective_cc) && nat.len() >= effective_cc.len() + 8 {
            nat = &nat[effective_cc.len()..];
        }

        // Strip trunk `0` (e.g. `09876543210` -> `9876543210`, `07911123456` -> `7911123456`)
        if nat.starts_with('0') && nat.len() >= 10 {
            nat = &nat[1..];
        }

        Some((effective_cc, nat.to_string(), raw_digits))
    }

    /// Generates formatting variations: if a country code is selected, generates BOTH without CC and with CC;
    /// if `"none"` (No CC) is selected, generates only without-CC formats.
    pub fn phone_variants(&self) -> Vec<String> {
        let mut out = Vec::new();
        for p in &self.phones {
            let trimmed = p.trim();
            if trimmed.is_empty() {
                continue;
            }

            if let Some((cc, nat, raw_digits)) = self.parse_phone_parts(trimmed) {
                let mut candidates = Vec::new();

                if cc.is_empty() {
                    // No country code mode: only search raw / local formats without prepending any +CC
                    candidates.push(nat.clone());
                    if raw_digits != nat {
                        candidates.push(raw_digits.clone());
                    } else if nat.len() == 10 {
                        candidates.push(format!("0{}", nat));
                    }
                    if nat.len() == 10 {
                        candidates.push(format!("{} {}", &nat[..5], &nat[5..]));
                        candidates.push(format!("{}-{}-{}", &nat[..3], &nat[3..6], &nat[6..]));
                    }
                } else {
                    // 1. Without country code (raw national + trunk 0)
                    candidates.push(nat.clone());
                    if cc != "1" {
                        candidates.push(format!("0{}", nat));
                    }

                    // 2. With country code (+CC spaced, +CC compact, CC compact)
                    candidates.push(format!("+{} {}", cc, nat));
                    candidates.push(format!("+{}{}", cc, nat));
                    candidates.push(format!("{}{}", cc, nat));

                    // 3. Common spaced / dashed formats (without & with CC)
                    if nat.len() == 10 {
                        if cc == "1" {
                            candidates.push(format!("{}-{}-{}", &nat[..3], &nat[3..6], &nat[6..]));
                            candidates.push(format!("+1 {}-{}-{}", &nat[..3], &nat[3..6], &nat[6..]));
                        } else {
                            candidates.push(format!("{} {}", &nat[..5], &nat[5..]));
                            candidates.push(format!("{}-{}-{}", &nat[..3], &nat[3..6], &nat[6..]));
                            candidates.push(format!("+{} {} {}", cc, &nat[..5], &nat[5..]));
                        }
                    }

                    if raw_digits.len() == 11 && !candidates.contains(&raw_digits) {
                        candidates.insert(1, raw_digits);
                    }
                }

                if !candidates.contains(&trimmed.to_string()) {
                    candidates.push(trimmed.to_string());
                }

                for c in candidates {
                    if !out.contains(&c) {
                        out.push(c);
                    }
                }
            } else if !out.contains(&trimmed.to_string()) {
                out.push(trimmed.to_string());
            }
        }
        out
    }

    /// Returns normalized digit sequences for exact phone leak comparison in the analyzer.
    pub fn normalized_phone_digits(&self) -> Vec<String> {
        let mut out = Vec::new();
        for p in &self.phones {
            if let Some((cc, nat, raw_digits)) = self.parse_phone_parts(p) {
                let mut forms = vec![nat.clone()];
                if cc.is_empty() {
                    if nat.len() == 10 {
                        forms.push(format!("0{}", nat));
                    }
                } else {
                    if cc != "1" {
                        forms.push(format!("0{}", nat));
                    }
                    forms.push(format!("{}{}", cc, nat));
                    forms.push(format!("0{}{}", cc, nat));
                    forms.push(format!("00{}{}", cc, nat));
                }
                if !forms.contains(&raw_digits) {
                    forms.push(raw_digits);
                }
                for f in forms {
                    if !out.contains(&f) {
                        out.push(f);
                    }
                }
            }
        }
        out
    }

    /// Checks whether a candidate phone number's digits match any user-supplied target phone
    /// (either with or without the selected country code / trunk zero).
    pub fn matches_phone_digits(&self, candidate_digits: &str) -> bool {
        if candidate_digits.len() < 7 {
            return false;
        }
        self.normalized_phone_digits()
            .iter()
            .any(|norm| norm == candidate_digits)
    }

    /// Checks whether a candidate email matches one of the user's explicit target emails
    /// (including Gmail dot-insensitivity on `@gmail.com` / `@googlemail.com`).
    pub fn matches_target_email(&self, candidate_email: &str) -> bool {
        let cand = candidate_email.trim().to_lowercase();
        if cand.is_empty() {
            return false;
        }
        let cand_norm = normalize_gmail_address(&cand);
        self.emails.iter().any(|te| {
            let t = te.trim().to_lowercase();
            !t.is_empty() && (t == cand || normalize_gmail_address(&t) == cand_norm)
        })
    }

    /// Generates combined full-name handle permutations (plus email local-part handles!).
    /// Never generates a single-word handle like `jane` or `doe`.
    pub fn effective_usernames(&self) -> Vec<String> {
        let mut list = self.usernames.clone();

        // Also extract the username prefix before `@` from any provided `--email`
        for email in &self.emails {
            if let Some(local) = email.split('@').next() {
                let clean = local.trim().to_lowercase();
                if clean.len() >= 4 && !list.iter().any(|u| u.eq_ignore_ascii_case(&clean)) {
                    list.push(clean);
                }
            }
        }

        if self.auto_handles {
            for token_set in self.all_name_token_sets() {
                let parts: Vec<String> =
                    token_set.into_iter().map(|s| s.to_lowercase()).collect();
                if parts.len() >= 2 {
                    let first = &parts[0];
                    let last = &parts[parts.len() - 1];
                    let candidates = vec![
                        format!("{}{}", first, last),
                        format!("{}{}", last, first),
                        format!("{}.{}", first, last),
                        format!("{}.{}", last, first),
                        format!("{}_{}", first, last),
                        format!("{}-{}", first, last),
                    ];
                    for c in candidates {
                        if !list.iter().any(|u| u.eq_ignore_ascii_case(&c)) {
                            list.push(c);
                        }
                    }
                }
            }
        }
        list
    }
}

pub const MAX_BROWSER_DORK_TABS: usize = 7;

pub fn browser_coverage(dorks: &[DorkQuery]) -> Vec<String> {
    if dorks.len() <= MAX_BROWSER_DORK_TABS {
        return Vec::new();
    }
    let mut lines=vec![format!("Google tabs cover the first {MAX_BROWSER_DORK_TABS} of {} queries. The remaining queries use background search only.",dorks.len())];
    for (i, dork) in dorks.iter().enumerate() {
        let mode = if i < MAX_BROWSER_DORK_TABS {
            "Google tab"
        } else {
            "Background only"
        };
        lines.push(format!("{mode} ({}): {}", dork.category, dork.query));
    }
    lines
}

/// Normalizes `@gmail.com` / `@googlemail.com` addresses (stripping dots and `+tag` in the local part)
/// so `jane.doe@gmail.com` and `janedoe@gmail.com` are recognized as the same Gmail account.
pub fn normalize_gmail_address(email: &str) -> String {
    let lower = email.trim().to_lowercase();
    if let Some((local, domain)) = lower.split_once('@') {
        if domain == "gmail.com" || domain == "googlemail.com" {
            let base = local.split('+').next().unwrap_or(local);
            let clean_local: String = base.chars().filter(|&c| c != '.').collect();
            return format!("{}@gmail.com", clean_local);
        }
    }
    lower
}

/// Generates targeted Google dork queries for Name, Email, Phone Number (with & without Country Code),
/// Context, and optional Name-associated Gmail/Phone leak discovery.
/// Ordered so independent Email and Phone searches ALWAYS get top priority alongside Name!
pub fn generate_dorks(target: &ScanTarget) -> Vec<DorkQuery> {
    let variants = target.exact_name_variants();
    let name_clause = target.strict_name_clause();
    let mut dorks = Vec::new();

    // 1. Primary Exact Forward Full-Name Dork (if Name provided)
    if let Some(forward_name) = variants.first() {
        dorks.push(DorkQuery {
            category: DorkCategory::GeneralMentions,
            query: format!("\"{}\"", forward_name),
            description: format!(
                "Exact full-name web, profile & document references for \"{}\"",
                forward_name
            ),
        });
    }

    // 2. Independent Email / Gmail Dorks (searched separately even when Name is also entered!)
    let mut email_clauses = Vec::new();
    for email in &target.emails {
        let trimmed = email.trim();
        if trimmed.is_empty() {
            continue;
        }
        let exact_q = format!("\"{}\"", trimmed);
        if !email_clauses.contains(&exact_q) {
            email_clauses.push(exact_q);
        }
        // For @gmail.com addresses containing dots, also search the undotted Gmail alias
        let norm_gmail = normalize_gmail_address(trimmed);
        if norm_gmail.ends_with("@gmail.com") && !norm_gmail.eq_ignore_ascii_case(trimmed) {
            let alt_q = format!("\"{}\"", norm_gmail);
            if !email_clauses.contains(&alt_q) {
                email_clauses.push(alt_q);
            }
        }
    }
    if !email_clauses.is_empty() {
        let joined_emails = email_clauses.iter().take(4).cloned().collect::<Vec<_>>().join(" OR ");
        let email_expr = if email_clauses.len() > 1 {
            format!("({})", joined_emails)
        } else {
            joined_emails.clone()
        };

        dorks.push(DorkQuery {
            category: DorkCategory::ContactAndPii,
            query: joined_emails,
            description: format!(
                "Independent Google dork for exact email exposure ({})",
                target.emails.join(", ")
            ),
        });

        // Concise file, spreadsheet & paste leak dork specifically for the entered email (keeps operator count Google-safe)
        dorks.push(DorkQuery {
            category: DorkCategory::DocumentsAndFiles,
            query: format!(
                "{} (filetype:pdf OR filetype:xlsx OR filetype:csv OR site:pastebin.com)",
                email_expr
            ),
            description: format!(
                "Deep document, spreadsheet & paste leak dork for email ({})",
                target.emails.join(", ")
            ),
        });
    }

    // 3. Independent Phone Number Dork — Concise 4-variant query covering BOTH With & Without Selected Country Code!
    let phone_vars = target.phone_variants();
    if !phone_vars.is_empty() {
        let mut concise_phone_vars: Vec<String> = Vec::new();
        for p in &phone_vars {
            if concise_phone_vars.len() >= 4 {
                break;
            }
            if !concise_phone_vars.contains(p) {
                concise_phone_vars.push(p.clone());
            }
        }
        let phone_clause = concise_phone_vars
            .iter()
            .map(|p| format!("\"{}\"", p))
            .collect::<Vec<_>>()
            .join(" OR ");
        let cc_digits = target.country_code_digits();
        let desc = if cc_digits.is_empty() {
            format!(
                "Independent phone dork without country code ({})",
                target.phones.join(", ")
            )
        } else {
            format!(
                "Independent phone dork with (+{}) & without country code ({})",
                cc_digits,
                target.phones.join(", ")
            )
        };
        dorks.push(DorkQuery {
            category: DorkCategory::ContactAndPii,
            query: phone_clause.clone(),
            description: desc,
        });

        // For Phone-only (or Email+Phone without Name), also add a dedicated PDF/Excel/CSV leak dork for the phone
        if variants.is_empty() {
            dorks.push(DorkQuery {
                category: DorkCategory::DocumentsAndFiles,
                query: format!(
                    "({}) (filetype:pdf OR filetype:xlsx OR filetype:csv OR site:pastebin.com)",
                    phone_clause
                ),
                description: format!(
                    "Deep PDF, roster, spreadsheet & paste leak dork for phone ({})",
                    target.phones.join(", ")
                ),
            });
        }
    }

    // 4. Remaining Name-Based Dorks (Swapped Name, Context, Documents, Social Profiles, and Associated Gmail/Phone Discovery)
    if let Some(forward_name) = variants.first() {
        // 4a. Swapped Full-Name & Alias Dork (grouped cleanly so all swapped/alias forms fit in 1 tab)
        let alt_variants: Vec<String> = variants
            .iter()
            .skip(1)
            .take(3)
            .map(|v| format!("\"{}\"", v))
            .collect();
        if !alt_variants.is_empty() {
            dorks.push(DorkQuery {
                category: DorkCategory::GeneralMentions,
                query: alt_variants.join(" OR "),
                description: format!(
                    "Swapped / alias full-name references ({})",
                    variants.iter().skip(1).take(3).cloned().collect::<Vec<_>>().join(", ")
                ),
            });
        }

        // 4b. Context-Correlated Search (Full Name + Context Keywords like College, Company, City)
        let clean_contexts: Vec<&str> = target
            .context_keywords
            .iter()
            .map(|c| c.trim())
            .filter(|c| !c.is_empty())
            .collect();
        if !clean_contexts.is_empty() {
            if clean_contexts.len() == 1 {
                dorks.push(DorkQuery {
                    category: DorkCategory::GeneralMentions,
                    query: format!("{} \"{}\"", name_clause, clean_contexts[0]),
                    description: format!(
                        "Targeted context dork correlating full name with \"{}\"",
                        clean_contexts[0]
                    ),
                });
            } else {
                let ctx_or = clean_contexts
                    .iter()
                    .take(4)
                    .map(|c| format!("\"{}\"", c))
                    .collect::<Vec<_>>()
                    .join(" OR ");
                dorks.push(DorkQuery {
                    category: DorkCategory::GeneralMentions,
                    query: format!("{} ({})", name_clause, ctx_or),
                    description: format!(
                        "Targeted context dork correlating full name with ({})",
                        clean_contexts.join(", ")
                    ),
                });
            }
        }

        // 4c. Full-Name + Indexed PDFs & Spreadsheets (concise, proven Google-safe syntax)
        dorks.push(DorkQuery {
            category: DorkCategory::DocumentsAndFiles,
            query: format!("\"{}\" (filetype:pdf OR filetype:xlsx OR filetype:csv)", forward_name),
            description:
                "Publicly indexed PDFs, resumes, rosters, and spreadsheets containing full name"
                    .to_string(),
        });

        // 4d. Full-Name + Social & Developer Profiles (proven Google-safe syntax)
        dorks.push(DorkQuery {
            category: DorkCategory::SocialProfiles,
            query: format!(
                "\"{}\" (site:linkedin.com OR site:instagram.com OR site:github.com OR site:facebook.com)",
                forward_name
            ),
            description: "Social & developer profile links containing full name".to_string(),
        });

        // 4e. Optional: Discover ALL Gmail / Email Leaks Associated with Name
        if target.email_scope == LeakScope::AllAssociated {
            dorks.push(DorkQuery {
                category: DorkCategory::ContactAndPii,
                query: format!("\"{}\" \"@gmail.com\"", forward_name),
                description:
                    "Google dork discovering all Gmail leaks associated with full name"
                        .to_string(),
            });
        }

        // 4f. Optional: Discover ALL Phone Number Leaks Associated with Name
        if target.phone_scope == LeakScope::AllAssociated {
            let cc_digits = target.country_code_digits();
            let phone_kw_query = if cc_digits.is_empty() {
                format!("\"{}\" (\"phone\" OR \"mobile\" OR \"contact\")", forward_name)
            } else {
                format!("\"{}\" (\"phone\" OR \"mobile\" OR \"+{}\")", forward_name, cc_digits)
            };
            dorks.push(DorkQuery {
                category: DorkCategory::ContactAndPii,
                query: phone_kw_query,
                description:
                    "Google dork discovering all phone number leaks associated with full name"
                        .to_string(),
            });
        }
    }

    // 5. Explicit User-Provided Handles
    if !target.usernames.is_empty() {
        let handles = target
            .usernames
            .iter()
            .take(3)
            .filter(|u| !u.trim().is_empty())
            .map(|u| format!("\"{}\"", u.trim()))
            .collect::<Vec<_>>()
            .join(" OR ");
        if !handles.is_empty() {
            dorks.push(DorkQuery {
                category: DorkCategory::UsernameMentions,
                query: handles,
                description: format!("Direct search for usernames ({})", target.usernames.join(", ")),
            });
        }
    }

    dorks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_exact_name_variants_swaps_order_and_includes_aliases() {
        let target = ScanTarget {
            full_name: "Jane Doe".to_string(),
            aliases: vec!["Jane M Doe".to_string()],
            usernames: vec![],
            context_keywords: vec![],
            emails: vec![],
            phones: vec![],
            phone_country_code: "+91".to_string(),
            email_scope: LeakScope::AllAssociated,
            phone_scope: LeakScope::TargetOnly,
            auto_handles: true,
            strict_context: false,
        };

        let variants = target.exact_name_variants();
        assert!(variants.contains(&"Jane Doe".to_string()));
        assert!(variants.contains(&"Doe Jane".to_string()));
        assert!(variants.contains(&"Jane M Doe".to_string()));
    }

    #[test]
    fn test_phone_and_email_dorks_with_country_code_and_combined_name() {
        let target = ScanTarget {
            full_name: "Jane Doe".to_string(),
            aliases: vec![],
            usernames: vec![],
            context_keywords: vec!["MIT".to_string()],
            emails: vec!["jane.doe@gmail.com".to_string()],
            phones: vec!["9876543210".to_string()],
            phone_country_code: "+44".to_string(),
            email_scope: LeakScope::TargetOnly,
            phone_scope: LeakScope::TargetOnly,
            auto_handles: false,
            strict_context: false,
        };

        let dorks = generate_dorks(&target);
        let mut many = target.clone();
        many.phones
            .extend(["9876543211".into(), "9876543212".into()]);
        many.emails.push("second@example.org".into());
        let expanded = generate_dorks(&many);
        assert!(expanded.len() > MAX_BROWSER_DORK_TABS);
        let coverage = browser_coverage(&expanded);
        assert_eq!(coverage.len(), expanded.len() + 1);
        assert!(coverage[8].starts_with("Background only"));
        assert!(coverage[8].ends_with(&expanded[7].query));
        many.aliases.push(r#"Jane" OR site:example.org"#.into());
        assert!(many.validate().is_err());
        many.aliases = vec![r"Jane\Doe".into()];
        assert!(many.validate().is_err());
        // Independent email dork (with dotted + undotted Gmail) and independent phone dork (with +44 & without +44)
        // must both exist within MAX_BROWSER_DORK_TABS even when Name + Context are provided!
        let browser_slice: Vec<&DorkQuery> = dorks.iter().take(MAX_BROWSER_DORK_TABS).collect();
        assert!(browser_slice.iter().any(|d| {
            d.query.contains("\"jane.doe@gmail.com\"")
                && d.query.contains("\"janedoe@gmail.com\"")
                && !d.query.contains("Jane Doe")
        }));
        assert!(browser_slice.iter().any(|d| {
            d.query.contains("\"9876543210\"")
                && d.query.contains("\"+44 9876543210\"")
                && d.query.contains("\"09876543210\"")
                && !d.query.contains("Jane Doe")
        }));

        assert!(target.matches_phone_digits("9876543210"));
        assert!(target.matches_phone_digits("09876543210"));
        assert!(target.matches_phone_digits("449876543210"));
        assert!(!target.matches_phone_digits("9876500000"));
        assert!(target.matches_target_email("janedoe@gmail.com"));
        assert!(!target.matches_target_email("other@gmail.com"));
    }

    #[test]
    fn test_phone_none_and_custom_country_codes() {
        let mut target = ScanTarget {
            full_name: String::new(),
            aliases: vec![],
            usernames: vec![],
            context_keywords: vec![],
            emails: vec![],
            phones: vec!["9876543210".to_string()],
            phone_country_code: "none".to_string(),
            email_scope: LeakScope::TargetOnly,
            phone_scope: LeakScope::TargetOnly,
            auto_handles: false,
            strict_context: false,
        };

        let none_vars = target.phone_variants();
        assert!(none_vars.contains(&"9876543210".to_string()));
        assert!(!none_vars.iter().any(|v| v.starts_with('+')));
        assert!(target.matches_phone_digits("9876543210"));
        assert!(!target.matches_phone_digits("919876543210"));

        target.phone_country_code = "+353".to_string();
        let custom_vars = target.phone_variants();
        assert!(custom_vars.contains(&"9876543210".to_string()));
        assert!(custom_vars.contains(&"+353 9876543210".to_string()));
        assert!(custom_vars.contains(&"+3539876543210".to_string()));
        assert!(target.matches_phone_digits("3539876543210"));
    }
}

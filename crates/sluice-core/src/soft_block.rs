use serde::{Deserialize, Serialize};

/// Pure header/status soft-block signature rule (zero HTML/DOM/body inspection).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftBlockRule {
    pub name: String,
    /// Optional HTTP status filter (`None` matches any status, including `200 OK` challenges).
    pub status: Option<u16>,
    /// Case-insensitive response header name.
    pub header_name: String,
    /// Optional case-insensitive substring match against the header value.
    pub header_value_contains: Option<String>,
}

/// Transport-layer soft-block detection settings feeding directly into `(origin, proxy)` AIMD.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SoftBlockConfig {
    pub enabled: bool,
    pub use_default_rules: bool,
    pub custom_rules: Vec<SoftBlockRule>,
    /// If true, an explicit session matching a soft-block rule is retired surgically after feedback.
    pub retire_session_on_match: bool,
    /// Optional explicit cooldown in ms when soft-blocked (`None` uses `aimd.default_retry_after_ms`).
    pub cooldown_ms: Option<u64>,
}

impl Default for SoftBlockConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            use_default_rules: true,
            custom_rules: Vec::new(),
            retire_session_on_match: false,
            cooldown_ms: None,
        }
    }
}

fn default_rules() -> &'static [(
    &'static str,
    Option<u16>,
    &'static str,
    Option<&'static str>,
)] {
    &[
        (
            "cloudflare_challenge",
            None,
            "cf-mitigated",
            Some("challenge"),
        ),
        ("datadome_protected", None, "x-datadome", Some("protected")),
        ("datadome_403", Some(403), "x-datadome-cid", None),
        (
            "aws_waf_captcha",
            None,
            "x-amzn-waf-action",
            Some("captcha"),
        ),
        (
            "aws_waf_challenge",
            None,
            "x-amzn-waf-action",
            Some("challenge"),
        ),
        ("perimeterx_block", None, "x-px-blocked", None),
        ("sluice_soft_block", None, "x-sluice-soft-block", None),
    ]
}

fn header_matches(
    headers: &[(String, String)],
    header_name: &str,
    value_contains: Option<&str>,
) -> bool {
    let needle_val = value_contains.map(|s| s.to_ascii_lowercase());
    headers.iter().any(|(k, v)| {
        if !k.eq_ignore_ascii_case(header_name) {
            return false;
        }
        match &needle_val {
            Some(sub) => v.to_ascii_lowercase().contains(sub),
            None => true,
        }
    })
}

/// Evaluates HTTP response `(status, headers)` against built-in and custom WAF challenge rules.
/// Returns the matched rule name if a transport-level soft-block signal was observed.
pub fn classify_soft_block(
    status: u16,
    headers: &[(String, String)],
    cfg: &SoftBlockConfig,
) -> Option<String> {
    if !cfg.enabled {
        return None;
    }

    // Check caller-supplied custom rules first so user-specific names win on overlap.
    for rule in &cfg.custom_rules {
        if let Some(expected_status) = rule.status
            && expected_status != status
        {
            continue;
        }
        if header_matches(
            headers,
            &rule.header_name,
            rule.header_value_contains.as_deref(),
        ) {
            return Some(rule.name.clone());
        }
    }

    if cfg.use_default_rules {
        for &(name, expected_status, header_name, val_sub) in default_rules() {
            if let Some(s) = expected_status
                && s != status
            {
                continue;
            }
            if header_matches(headers, header_name, val_sub) {
                return Some(name.to_string());
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_waf_headers_match_even_on_200_and_403() {
        let cfg = SoftBlockConfig::default();

        let cf_headers = vec![
            ("cf-mitigated".to_string(), "challenge".to_string()),
            ("content-type".to_string(), "text/html".to_string()),
        ];
        assert_eq!(
            classify_soft_block(403, &cf_headers, &cfg).as_deref(),
            Some("cloudflare_challenge")
        );
        // Even a 200 OK stealth challenge page with cf-mitigated is caught.
        assert_eq!(
            classify_soft_block(200, &cf_headers, &cfg).as_deref(),
            Some("cloudflare_challenge")
        );

        let aws_headers = vec![("X-Amzn-Waf-Action".to_string(), "CAPTCHA".to_string())];
        assert_eq!(
            classify_soft_block(202, &aws_headers, &cfg).as_deref(),
            Some("aws_waf_captcha")
        );

        // Normal 200 response with zero challenge headers must never false-positive.
        let clean = vec![
            ("content-type".to_string(), "text/html".to_string()),
            ("cf-ray".to_string(), "abc123-LHR".to_string()),
        ];
        assert_eq!(classify_soft_block(200, &clean, &cfg), None);
    }

    #[test]
    fn custom_rules_work_and_disabled_mode_returns_none() {
        let mut cfg = SoftBlockConfig {
            enabled: true,
            use_default_rules: false,
            custom_rules: vec![SoftBlockRule {
                name: "acme_bot_wall".to_string(),
                status: Some(200),
                header_name: "x-acme-gate".to_string(),
                header_value_contains: Some("verify".to_string()),
            }],
            retire_session_on_match: false,
            cooldown_ms: None,
        };
        let hdrs = vec![("x-acme-gate".to_string(), "please-verify-human".to_string())];
        assert_eq!(
            classify_soft_block(200, &hdrs, &cfg).as_deref(),
            Some("acme_bot_wall")
        );
        // Status mismatch skips the rule.
        assert_eq!(classify_soft_block(404, &hdrs, &cfg), None);

        cfg.enabled = false;
        assert_eq!(classify_soft_block(200, &hdrs, &cfg), None);
    }
}

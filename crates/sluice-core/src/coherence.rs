use serde::{Deserialize, Serialize};

use crate::config::TlsProfile;

/// Policy governing L4–L7 header/profile coherence checks (`User-Agent` and `Sec-CH-UA*`
/// vs. the session's pinned BoringSSL `TlsProfile`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoherenceMode {
    /// Disable header coherence inspection completely.
    Off,
    /// Record telemetry warnings and JSONL events on mismatch without mutating headers (default).
    #[default]
    Warn,
    /// Record warnings AND strip conflicting `User-Agent` / `Sec-CH-UA*` headers so `wreq-util`'s
    /// profile-accurate browser defaults take over seamlessly.
    Enforce,
}

impl CoherenceMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" => Some(Self::Off),
            "warn" => Some(Self::Warn),
            "enforce" | "strict" | "heal" => Some(Self::Enforce),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserFamily {
    Chrome,
    Firefox,
    Safari,
    Edge,
}

impl BrowserFamily {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Safari => "safari",
            Self::Edge => "edge",
        }
    }

    pub fn supports_client_hints(self) -> bool {
        matches!(self, Self::Chrome | Self::Edge)
    }
}

impl TlsProfile {
    pub fn family(self) -> BrowserFamily {
        match self {
            Self::Chrome131 | Self::Chrome136 | Self::Chrome142 => BrowserFamily::Chrome,
            Self::Firefox133 | Self::Firefox136 | Self::Firefox144 => BrowserFamily::Firefox,
            Self::Safari18 => BrowserFamily::Safari,
            Self::Edge136 => BrowserFamily::Edge,
        }
    }

    pub fn major_version(self) -> u16 {
        match self {
            Self::Chrome131 => 131,
            Self::Chrome136 => 136,
            Self::Chrome142 => 142,
            Self::Firefox133 => 133,
            Self::Firefox136 => 136,
            Self::Firefox144 => 144,
            Self::Safari18 => 18,
            Self::Edge136 => 136,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoherenceReport {
    pub violations: Vec<String>,
    pub strip_user_agent: bool,
    pub strip_client_hints: bool,
}

impl CoherenceReport {
    pub fn is_clean(&self) -> bool {
        self.violations.is_empty()
    }
}

const NON_BROWSER_UA_TOKENS: &[&str] = &[
    "curl/",
    "undici",
    "node-fetch",
    "python-requests",
    "python-urllib",
    "httpx/",
    "aiohttp/",
    "axios/",
    "go-http-client",
    "got/",
    "wget/",
    "libwww-perl",
];

fn parse_ua_family_and_major(
    ua: &str,
) -> (Option<BrowserFamily>, Option<u16>, Option<&'static str>) {
    let lower = ua.to_ascii_lowercase();
    for token in NON_BROWSER_UA_TOKENS {
        if lower.contains(token) {
            return (None, None, Some(*token));
        }
    }
    if let Some(major) = extract_token_major(&lower, "edg/")
        .or_else(|| extract_token_major(&lower, "edga/"))
        .or_else(|| extract_token_major(&lower, "edgios/"))
    {
        return (Some(BrowserFamily::Edge), Some(major), None);
    }
    if let Some(major) =
        extract_token_major(&lower, "firefox/").or_else(|| extract_token_major(&lower, "fxios/"))
    {
        return (Some(BrowserFamily::Firefox), Some(major), None);
    }
    if let Some(major) =
        extract_token_major(&lower, "chrome/").or_else(|| extract_token_major(&lower, "crios/"))
    {
        return (Some(BrowserFamily::Chrome), Some(major), None);
    }
    if lower.contains("safari/") && !lower.contains("chrome/") && !lower.contains("edg/") {
        let major = extract_token_major(&lower, "version/");
        return (Some(BrowserFamily::Safari), major, None);
    }
    (None, None, None)
}

fn extract_token_major(haystack: &str, needle: &str) -> Option<u16> {
    let idx = haystack.find(needle)?;
    let rest = &haystack[idx + needle.len()..];
    let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
    if digits.is_empty() {
        return None;
    }
    digits.parse::<u16>().ok()
}

/// Extracts non-GREASE Chromium/Chrome/Edge major versions from a `Sec-CH-UA` header value,
/// e.g. `"Chromium";v="136", "Google Chrome";v="136", "Not.A/Brand";v="99"`.
fn extract_sec_ch_ua_majors(value: &str) -> Vec<(String, u16)> {
    let mut out = Vec::new();
    for part in value.split(',') {
        let mut segments = part.split(';');
        let Some(raw_brand) = segments.next() else {
            continue;
        };
        let brand = raw_brand.trim().trim_matches('"').to_ascii_lowercase();
        let is_known_brand =
            brand == "chromium" || brand == "google chrome" || brand == "microsoft edge";
        if !is_known_brand {
            continue;
        }
        for param in segments {
            let trimmed = param.trim();
            if let Some(raw_v) = trimmed
                .strip_prefix("v=")
                .or_else(|| trimmed.strip_prefix("V="))
            {
                let v_str = raw_v.trim().trim_matches('"');
                let digits: String = v_str.chars().take_while(|c| c.is_ascii_digit()).collect();
                if let Ok(major) = digits.parse::<u16>() {
                    out.push((brand.clone(), major));
                }
            }
        }
    }
    out
}

/// Evaluates caller-provided HTTP headers against the session's pinned `TlsProfile`.
pub fn evaluate_headers(
    profile: TlsProfile,
    headers: &[(String, String)],
    mode: CoherenceMode,
) -> CoherenceReport {
    if mode == CoherenceMode::Off {
        return CoherenceReport {
            violations: Vec::new(),
            strip_user_agent: false,
            strip_client_hints: false,
        };
    }

    let expected_family = profile.family();
    let expected_major = profile.major_version();
    let mut violations = Vec::new();
    let mut strip_user_agent = false;
    let mut strip_client_hints = false;

    for (name, value) in headers {
        let lower_name = name.to_ascii_lowercase();
        if lower_name == "user-agent" {
            let (obs_family, obs_major, non_browser) = parse_ua_family_and_major(value);
            if let Some(tok) = non_browser {
                violations.push(format!(
                    "ua_non_browser({tok}) conflicts with {}",
                    profile.as_str()
                ));
                strip_user_agent = true;
            } else if let Some(fam) = obs_family {
                if fam != expected_family {
                    violations.push(format!(
                        "ua_family_mismatch(got={}, expected={})",
                        fam.as_str(),
                        expected_family.as_str()
                    ));
                    strip_user_agent = true;
                } else if let Some(maj) = obs_major
                    && maj != expected_major
                {
                    violations.push(format!(
                        "ua_major_mismatch(got={maj}, expected={expected_major})"
                    ));
                    strip_user_agent = true;
                }
            }
        } else if lower_name.starts_with("sec-ch-ua") {
            if !expected_family.supports_client_hints() {
                violations.push(format!(
                    "client_hints_leak({lower_name} forbidden on {})",
                    profile.as_str()
                ));
                strip_client_hints = true;
            } else if lower_name == "sec-ch-ua" {
                for (brand, maj) in extract_sec_ch_ua_majors(value) {
                    if maj != expected_major {
                        violations.push(format!(
                            "sec_ch_ua_major_mismatch(brand={brand}, got={maj}, expected={expected_major})"
                        ));
                        strip_client_hints = true;
                    }
                    if expected_family == BrowserFamily::Chrome && brand == "microsoft edge" {
                        violations.push(format!(
                            "sec_ch_ua_brand_mismatch(got={brand}, expected=chrome)"
                        ));
                        strip_client_hints = true;
                    }
                    if expected_family == BrowserFamily::Edge && brand == "google chrome" {
                        violations.push(format!(
                            "sec_ch_ua_brand_mismatch(got={brand}, expected=edge)"
                        ));
                        strip_client_hints = true;
                    }
                }
            }
        }
    }

    CoherenceReport {
        violations,
        strip_user_agent,
        strip_client_hints,
    }
}

/// Evaluates headers and, when `mode == CoherenceMode::Enforce`, returns a filtered header list
/// with conflicting `User-Agent` / `Sec-CH-UA*` entries removed so `wreq-util`'s profile-exact
/// defaults apply automatically.
pub fn apply_header_coherence(
    profile: TlsProfile,
    headers: &[(String, String)],
    mode: CoherenceMode,
) -> (CoherenceReport, Option<Vec<(String, String)>>) {
    let report = evaluate_headers(profile, headers, mode);
    if mode != CoherenceMode::Enforce || (!report.strip_user_agent && !report.strip_client_hints) {
        return (report, None);
    }

    let filtered = headers
        .iter()
        .filter(|(k, _)| {
            let lower = k.to_ascii_lowercase();
            if report.strip_user_agent && lower == "user-agent" {
                return false;
            }
            if report.strip_client_hints && lower.starts_with("sec-ch-ua") {
                return false;
            }
            true
        })
        .cloned()
        .collect();
    (report, Some(filtered))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_matching_chrome_headers_pass_without_mutation() {
        let headers = vec![
            (
                "user-agent".to_string(),
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36".to_string(),
            ),
            (
                "sec-ch-ua".to_string(),
                r#""Chromium";v="136", "Google Chrome";v="136", "Not.A/Brand";v="99""#.to_string(),
            ),
            ("accept".to_string(), "text/html".to_string()),
        ];

        let (report, rewritten) =
            apply_header_coherence(TlsProfile::Chrome136, &headers, CoherenceMode::Enforce);
        assert!(
            report.is_clean(),
            "unexpected violations: {:?}",
            report.violations
        );
        assert!(rewritten.is_none());
    }

    #[test]
    fn firefox_ua_and_client_hints_leak_are_caught_and_healed_in_enforce_mode() {
        let headers = vec![
            (
                "user-agent".to_string(),
                "Mozilla/5.0 (X11; Linux x86_64; rv:136.0) Gecko/20100101 Firefox/136.0"
                    .to_string(),
            ),
            (
                "sec-ch-ua".to_string(),
                r#""Chromium";v="120", "Google Chrome";v="120""#.to_string(),
            ),
            ("x-custom".to_string(), "keep-me".to_string()),
        ];

        let (warn_rep, warn_rewritten) =
            apply_header_coherence(TlsProfile::Chrome136, &headers, CoherenceMode::Warn);
        assert!(!warn_rep.is_clean());
        assert!(
            warn_rewritten.is_none(),
            "Warn mode must never mutate headers"
        );

        let (enf_rep, enf_rewritten) =
            apply_header_coherence(TlsProfile::Chrome136, &headers, CoherenceMode::Enforce);
        assert!(enf_rep.strip_user_agent);
        assert!(enf_rep.strip_client_hints);
        let kept = enf_rewritten.expect("Enforce mode should strip mismatched headers");
        assert_eq!(kept, vec![("x-custom".to_string(), "keep-me".to_string())]);
    }

    #[test]
    fn client_hints_on_firefox_or_safari_are_flagged_as_leaks() {
        let headers = vec![
            ("sec-ch-ua".to_string(), r#""Chromium";v="136""#.to_string()),
            ("sec-ch-ua-platform".to_string(), r#""macOS""#.to_string()),
            ("cookie".to_string(), "sid=abc".to_string()),
        ];
        let (rep, rewritten) =
            apply_header_coherence(TlsProfile::Firefox136, &headers, CoherenceMode::Enforce);
        assert_eq!(rep.violations.len(), 2);
        assert!(rep.strip_client_hints);
        assert!(!rep.strip_user_agent);
        assert_eq!(
            rewritten.unwrap(),
            vec![("cookie".to_string(), "sid=abc".to_string())]
        );
    }

    #[test]
    fn non_browser_ua_flagged_on_browser_tls_profile() {
        let headers = vec![("User-Agent".to_string(), "curl/8.7.1".to_string())];
        let rep = evaluate_headers(TlsProfile::Safari18, &headers, CoherenceMode::Warn);
        assert_eq!(rep.violations.len(), 1);
        assert!(rep.violations[0].contains("ua_non_browser"));
    }
}

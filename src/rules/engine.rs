use super::parser::{Action, Matcher, ParsedRule};
use crate::geo::geosite::GeoSiteDb;

#[derive(Debug)]
pub struct MatchResult<'a> {
    pub rule_index: usize,
    pub rule_raw: &'a str,
    pub action: &'a Action,
}

pub struct RuleEngine {
    rules: Vec<CompiledRule>,
    geosite: GeoSiteDb,
}

struct CompiledRule {
    raw: String,
    matcher: CompiledMatcher,
    qtypes: Option<Vec<u16>>,
    action: Action,
}

enum CompiledMatcher {
    Any,
    Name(String),
    Suffix(String),
    Wildcard(String),
    Keyword(String),
    Regex(regex::bytes::Regex),
    GeoSiteKey(String),
    QTypeOnly,
}

impl RuleEngine {
    pub fn new(parsed_rules: Vec<ParsedRule>, geosite: GeoSiteDb) -> Self {
        let rules = parsed_rules
            .into_iter()
            .map(|r| {
                let matcher = match r.matcher {
                    Matcher::Any => CompiledMatcher::Any,
                    Matcher::Name(s) => CompiledMatcher::Name(s),
                    Matcher::Suffix(s) => CompiledMatcher::Suffix(s),
                    Matcher::Wildcard(s) => CompiledMatcher::Wildcard(s),
                    Matcher::Keyword(s) => CompiledMatcher::Keyword(s),
                    Matcher::Regex(re) => CompiledMatcher::Regex(re),
                    Matcher::GeoSite(q) => CompiledMatcher::GeoSiteKey(q.canonical_key()),
                    Matcher::QTypeOnly => CompiledMatcher::QTypeOnly,
                };
                CompiledRule {
                    raw: r.raw,
                    matcher,
                    qtypes: r.qtypes,
                    action: r.action,
                }
            })
            .collect();
        Self { rules, geosite }
    }

    /// Evaluate rules strictly in order; first matching rule wins.
    pub fn match_query(&self, norm_domain: &str, qtype: u16) -> Option<MatchResult<'_>> {
        for (idx, rule) in self.rules.iter().enumerate() {
            if let Some(ref allowed_qtypes) = rule.qtypes {
                if !allowed_qtypes.contains(&qtype) {
                    continue;
                }
            }
            let matched = match &rule.matcher {
                CompiledMatcher::Any | CompiledMatcher::QTypeOnly => true,
                CompiledMatcher::Name(target) => norm_domain == target,
                CompiledMatcher::Suffix(suffix) => domain_matches_suffix(norm_domain, suffix),
                CompiledMatcher::Wildcard(pattern) => wildcard_match(pattern, norm_domain),
                CompiledMatcher::Keyword(kw) => norm_domain.contains(kw.as_str()),
                CompiledMatcher::Regex(re) => re.is_match(norm_domain.as_bytes()),
                CompiledMatcher::GeoSiteKey(key) => self.geosite.matches(key, norm_domain),
            };
            if matched {
                return Some(MatchResult {
                    rule_index: idx,
                    rule_raw: &rule.raw,
                    action: &rule.action,
                });
            }
        }
        None
    }
}

/// DNS label-boundary suffix match:
/// `google.com` matches `google.com` and `www.google.com`, but NEVER `evilgoogle.com`.
pub fn domain_matches_suffix(domain: &str, suffix: &str) -> bool {
    if domain == suffix {
        return true;
    }
    if domain.len() > suffix.len() && domain.ends_with(suffix) {
        let dot_pos = domain.len() - suffix.len() - 1;
        return domain.as_bytes()[dot_pos] == b'.';
    }
    false
}

/// Linear-time O(N) iterative wildcard matcher (`*` matches 0..N chars, `?` matches 1 char).
/// No regex overhead and immune to catastrophic backtracking.
pub fn wildcard_match(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::types::{QTYPE_A, QTYPE_AAAA};
    use crate::rules::parser::parse_rule;

    #[test]
    fn test_suffix_label_boundary() {
        assert!(domain_matches_suffix("google.com", "google.com"));
        assert!(domain_matches_suffix("www.google.com", "google.com"));
        assert!(domain_matches_suffix("a.b.google.com", "google.com"));
        assert!(!domain_matches_suffix("evilgoogle.com", "google.com"));
        assert!(!domain_matches_suffix("google.com.evil.org", "google.com"));
    }

    #[test]
    fn test_wildcard_match() {
        assert!(wildcard_match("*app.google.com", "app.google.com"));
        assert!(wildcard_match("*app.google.com", "myapp.google.com"));
        assert!(wildcard_match("*app.google.com", "a.b.app.google.com"));
        assert!(!wildcard_match("*app.google.com", "app.google.org"));
        assert!(wildcard_match("cdn?.example.com", "cdn1.example.com"));
        assert!(!wildcard_match("cdn?.example.com", "cdn12.example.com"));
    }

    #[test]
    fn test_ordered_first_match_and_qtype() {
        let rules = vec![
            parse_rule("name,localhost,[127.0.0.1,::1]").unwrap(),
            parse_rule("qtype,AAAA,NODATA").unwrap(),
            parse_rule("suffix,google.com,[192.168.2.4]").unwrap(),
            parse_rule(r"regex,/.*magic\.app\.run/,NXDOMAIN").unwrap(),
            parse_rule("wildcard,*app.google.com,NODATA").unwrap(),
            parse_rule(",,DEFAULT").unwrap(),
        ];
        let engine = RuleEngine::new(rules, GeoSiteDb::empty());

        // localhost keeps AAAA because it precedes `qtype,AAAA,NODATA`
        let m = engine.match_query("localhost", QTYPE_AAAA).unwrap();
        assert_eq!(m.rule_index, 0);

        // google.com AAAA hits `qtype,AAAA,NODATA`
        let m = engine.match_query("google.com", QTYPE_AAAA).unwrap();
        assert_eq!(m.rule_index, 1);
        assert_eq!(*m.action, Action::NoData);

        // google.com A hits suffix rule
        let m = engine.match_query("mail.google.com", QTYPE_A).unwrap();
        assert_eq!(m.rule_index, 2);

        // regex hits NXDOMAIN
        let m = engine.match_query("foo.magic.app.run", QTYPE_A).unwrap();
        assert_eq!(*m.action, Action::NxDomain);

        // unknown falls through to DEFAULT
        let m = engine.match_query("example.org", QTYPE_A).unwrap();
        assert_eq!(*m.action, Action::Upstream("DEFAULT".into()));
    }
}

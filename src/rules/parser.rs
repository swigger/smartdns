use crate::dns::types::{normalize_domain, parse_qtype};
use crate::geo::geosite::GeoSiteQuery;
use anyhow::{anyhow, bail, Result};
use regex::bytes::{Regex, RegexBuilder};
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub enum Matcher {
    Any,
    Name(String),
    Suffix(String),
    Wildcard(String),
    Keyword(String),
    Regex(Regex),
    GeoSite(GeoSiteQuery),
    QTypeOnly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    StaticIps(Vec<IpAddr>),
    NxDomain,
    NoData,
    Refused,
    Upstream(String),
}

#[derive(Debug, Clone)]
pub struct ParsedRule {
    pub raw: String,
    pub matcher: Matcher,
    /// Optional QTYPE filter. When `Some`, the rule ONLY matches if query QTYPE is in this list.
    pub qtypes: Option<Vec<u16>>,
    pub action: Action,
}

/// Parse a rule string of the form `<matcher>[:<qtypes>],<pattern>,<action>`.
/// Correctly handles commas inside `/.../` regexes and `[ip1,ip2,...]` static IP lists.
pub fn parse_rule(input: &str) -> Result<ParsedRule> {
    let trimmed = input.trim();
    let parts = split_rule_tokens(trimmed)?;
    if parts.len() != 3 {
        bail!(
            "rule '{input}' must have exactly 3 comma-separated fields (<matcher>,<pattern>,<action>), found {}",
            parts.len()
        );
    }

    let raw_matcher_spec = parts[0].trim();
    let raw_pattern = parts[1].trim();
    let raw_action = parts[2].trim();

    let (matcher_kind, mut qtypes) = parse_matcher_spec(raw_matcher_spec)?;

    let matcher = match matcher_kind.as_str() {
        "" | "any" | "default" => {
            if !raw_pattern.is_empty() {
                bail!("catch-all rule '{input}' must have an empty pattern");
            }
            Matcher::Any
        }
        "name" | "full" | "exact" => {
            let norm = normalize_domain(raw_pattern);
            if norm.is_empty() {
                bail!("empty domain in 'name' rule '{input}'");
            }
            Matcher::Name(norm)
        }
        "suffix" | "domain" => {
            let norm = normalize_domain(raw_pattern);
            if norm.is_empty() {
                bail!("empty domain in 'suffix' rule '{input}'");
            }
            Matcher::Suffix(norm)
        }
        "wildcard" => {
            let norm = raw_pattern.trim().trim_end_matches('.').to_ascii_lowercase();
            if norm.is_empty() {
                bail!("empty pattern in 'wildcard' rule '{input}'");
            }
            Matcher::Wildcard(norm)
        }
        "keyword" | "plain" => {
            let norm = raw_pattern.trim().to_ascii_lowercase();
            if norm.is_empty() {
                bail!("empty pattern in 'keyword' rule '{input}'");
            }
            Matcher::Keyword(norm)
        }
        "regex" => {
            let pattern_inner = unwrap_regex_literal(raw_pattern)?;
            let re = RegexBuilder::new(&pattern_inner)
                .unicode(false)
                .case_insensitive(true)
                .build()
                .map_err(|e| anyhow!("invalid regex in rule '{input}': {e}"))?;
            Matcher::Regex(re)
        }
        "geosite" => {
            let q = GeoSiteQuery::parse(raw_pattern)
                .map_err(|e| anyhow!("invalid GeoSite rule '{input}': {e}"))?;
            Matcher::GeoSite(q)
        }
        "qtype" => {
            if qtypes.is_some() {
                bail!("redundant ':QTYPE' modifier on 'qtype' matcher in rule '{input}'");
            }
            let parsed_qt = parse_qtype_list(raw_pattern)
                .map_err(|e| anyhow!("invalid qtype pattern in rule '{input}': {e}"))?;
            qtypes = Some(parsed_qt);
            Matcher::QTypeOnly
        }
        other => bail!("unknown matcher '{other}' in rule '{input}'"),
    };

    let action = parse_action(raw_action)
        .map_err(|e| anyhow!("invalid action in rule '{input}': {e}"))?;

    Ok(ParsedRule {
        raw: trimmed.to_string(),
        matcher,
        qtypes,
        action,
    })
}

fn parse_matcher_spec(spec: &str) -> Result<(String, Option<Vec<u16>>)> {
    if let Some((kind, qt_expr)) = spec.split_once(':') {
        let qtypes = parse_qtype_list(qt_expr)?;
        Ok((kind.trim().to_ascii_lowercase(), Some(qtypes)))
    } else {
        Ok((spec.trim().to_ascii_lowercase(), None))
    }
}

fn parse_qtype_list(expr: &str) -> Result<Vec<u16>> {
    let mut out = Vec::new();
    for part in expr.split('|') {
        let p = part.trim();
        if p.is_empty() {
            bail!("empty QTYPE entry in '{expr}'");
        }
        let code = parse_qtype(p)?;
        if !out.contains(&code) {
            out.push(code);
        }
    }
    if out.is_empty() {
        bail!("empty QTYPE list");
    }
    Ok(out)
}

fn unwrap_regex_literal(raw: &str) -> Result<String> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("empty regex pattern");
    }
    if let Some(inner) = s.strip_prefix('/').and_then(|rest| rest.strip_suffix('/')) {
        // Unescape `\/` to `/` while keeping all other regex escapes intact
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars().peekable();
        while let Some(c) = chars.next() {
            if c == '\\' && chars.peek() == Some(&'/') {
                chars.next();
                out.push('/');
            } else {
                out.push(c);
            }
        }
        Ok(out)
    } else {
        Ok(s.to_string())
    }
}

fn parse_action(raw: &str) -> Result<Action> {
    if raw.is_empty() {
        bail!("action cannot be empty");
    }
    if raw.starts_with('[') || raw.ends_with(']') {
        let inner = raw
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .ok_or_else(|| anyhow!("unmatched brackets in static IP list '{raw}'"))?;
        let mut ips = Vec::new();
        for item in inner.split(',') {
            let trimmed = item.trim();
            if trimmed.is_empty() {
                continue;
            }
            let ip: IpAddr = trimmed
                .parse()
                .map_err(|_| anyhow!("invalid IP address '{trimmed}' in '{raw}'"))?;
            ips.push(ip);
        }
        if ips.is_empty() {
            bail!("static IP list '{raw}' is empty");
        }
        return Ok(Action::StaticIps(ips));
    }

    match raw.to_ascii_uppercase().as_str() {
        "NXDOMAIN" => Ok(Action::NxDomain),
        "NODATA" => Ok(Action::NoData),
        "REFUSED" => Ok(Action::Refused),
        _ => Ok(Action::Upstream(raw.to_string())),
    }
}

/// Lexer-aware comma splitter that respects `[...]` and `/.../` (with `\/` escape).
fn split_rule_tokens(input: &str) -> Result<Vec<&str>> {
    let bytes = input.as_bytes();
    let mut parts = Vec::with_capacity(3);
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_brackets = false;
    let mut in_regex = false;
    let mut at_token_start = true;

    while i < bytes.len() {
        let b = bytes[i];
        if in_regex {
            if b == b'\\' {
                // Skip escaped next byte if present
                i += 2;
                continue;
            }
            if b == b'/' {
                in_regex = false;
            }
            i += 1;
            continue;
        }
        if in_brackets {
            if b == b']' {
                in_brackets = false;
            }
            i += 1;
            continue;
        }

        if at_token_start && b.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if at_token_start && b == b'/' {
            in_regex = true;
            at_token_start = false;
            i += 1;
            continue;
        }
        if b == b'[' {
            in_brackets = true;
            at_token_start = false;
            i += 1;
            continue;
        }
        if b == b',' {
            parts.push(&input[start..i]);
            start = i + 1;
            at_token_start = true;
            i += 1;
            continue;
        }
        at_token_start = false;
        i += 1;
    }

    if in_regex {
        bail!("unterminated regex literal '/.../' in rule '{input}'");
    }
    if in_brackets {
        bail!("unterminated IP list '[...]' in rule '{input}'");
    }

    parts.push(&input[start..]);
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::types::{QTYPE_AAAA, QTYPE_HTTPS};

    #[test]
    fn test_parse_all_rule_forms() {
        let r1 = parse_rule("GeoSite,CN,UPSTREAM1").unwrap();
        assert!(matches!(r1.matcher, Matcher::GeoSite(ref q) if q.tag == "cn"));
        assert_eq!(r1.action, Action::Upstream("UPSTREAM1".into()));

        let r2 = parse_rule("name,localhost,[127.0.0.1]").unwrap();
        assert!(matches!(r2.matcher, Matcher::Name(ref n) if n == "localhost"));
        assert_eq!(
            r2.action,
            Action::StaticIps(vec!["127.0.0.1".parse().unwrap()])
        );

        let r3 = parse_rule("name,testserver.com,[192.168.2.2, 192.168.2.3, ::1]").unwrap();
        assert_eq!(
            r3.action,
            Action::StaticIps(vec![
                "192.168.2.2".parse().unwrap(),
                "192.168.2.3".parse().unwrap(),
                "::1".parse().unwrap(),
            ])
        );

        let r4 = parse_rule(r"regex,/.*magic\.app\.run/,NXDOMAIN").unwrap();
        assert!(matches!(r4.matcher, Matcher::Regex(_)));
        assert_eq!(r4.action, Action::NxDomain);

        // Comma inside regex quantifier `{1,3}` must NOT break token splitting
        let r5 = parse_rule(r"regex,/a{1,3}\.example\.com/,NODATA").unwrap();
        assert!(matches!(r5.matcher, Matcher::Regex(ref re) if re.is_match(b"aa.example.com")));
        assert_eq!(r5.action, Action::NoData);

        let r6 = parse_rule("wildcard,*app.google.com,NODATA").unwrap();
        assert!(matches!(r6.matcher, Matcher::Wildcard(ref w) if w == "*app.google.com"));

        let r7 = parse_rule(",,DEFAULT").unwrap();
        assert!(matches!(r7.matcher, Matcher::Any));
        assert_eq!(r7.action, Action::Upstream("DEFAULT".into()));

        let r8 = parse_rule("qtype,AAAA|HTTPS,NODATA").unwrap();
        assert!(matches!(r8.matcher, Matcher::QTypeOnly));
        assert_eq!(r8.qtypes, Some(vec![QTYPE_AAAA, QTYPE_HTTPS]));

        let r9 = parse_rule("GeoSite:AAAA,geolocation-!cn,NODATA").unwrap();
        assert!(matches!(r9.matcher, Matcher::GeoSite(ref q) if q.tag == "geolocation-!cn"));
        assert_eq!(r9.qtypes, Some(vec![QTYPE_AAAA]));
    }
}

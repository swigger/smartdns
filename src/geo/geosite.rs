use super::protobuf::ProtoReader;
use anyhow::{anyhow, bail, Context, Result};
use regex::bytes::{Regex, RegexBuilder};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

/// Parsed GeoSite selector, e.g. `CN`, `google@cn`, `google@!cn`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct GeoSiteQuery {
    /// Lowercased country/category code (e.g. "cn", "geolocation-!cn", "google").
    pub tag: String,
    /// Optional attribute filters: `(attr_key_lower, must_be_present)`.
    pub attrs: Vec<(String, bool)>,
}

impl GeoSiteQuery {
    pub fn parse(spec: &str) -> Result<Self> {
        let s = spec.trim();
        if s.is_empty() {
            bail!("empty GeoSite tag");
        }
        let mut parts = s.split('@');
        let tag = parts
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if tag.is_empty() {
            bail!("empty GeoSite tag in '{spec}'");
        }
        let mut attrs = Vec::new();
        for raw_attr in parts {
            let a = raw_attr.trim();
            if a.is_empty() {
                bail!("empty @attribute in GeoSite selector '{spec}'");
            }
            if let Some(neg) = a.strip_prefix('!') {
                let k = neg.trim().to_ascii_lowercase();
                if k.is_empty() {
                    bail!("empty negated @attribute in '{spec}'");
                }
                attrs.push((k, false));
            } else {
                attrs.push((a.to_ascii_lowercase(), true));
            }
        }
        Ok(Self { tag, attrs })
    }

    pub fn canonical_key(&self) -> String {
        if self.attrs.is_empty() {
            self.tag.clone()
        } else {
            let mut key = self.tag.clone();
            for (k, inc) in &self.attrs {
                key.push('@');
                if !inc {
                    key.push('!');
                }
                key.push_str(k);
            }
            key
        }
    }
}

/// Memory-compact sorted flat byte arena for exact & suffix domain lookup.
/// Avoids per-String heap allocations (~1.3 MB for 50k domains, nanosecond binary search).
#[derive(Debug, Default)]
struct CompactDomainSet {
    arena: Box<[u8]>,
    entries: Box<[(u32, u16)]>,
}

impl CompactDomainSet {
    fn from_strings(mut items: Vec<String>) -> Self {
        if items.is_empty() {
            return Self::default();
        }
        items.sort_unstable();
        items.dedup();

        let total_bytes: usize = items.iter().map(|s| s.len()).sum();
        let mut arena = Vec::with_capacity(total_bytes);
        let mut entries = Vec::with_capacity(items.len());
        for s in items {
            if s.len() > u16::MAX as usize || arena.len() > u32::MAX as usize {
                continue;
            }
            let off = arena.len() as u32;
            let len = s.len() as u16;
            arena.extend_from_slice(s.as_bytes());
            entries.push((off, len));
        }
        Self {
            arena: arena.into_boxed_slice(),
            entries: entries.into_boxed_slice(),
        }
    }

    fn contains(&self, needle: &str) -> bool {
        if self.entries.is_empty() {
            return false;
        }
        let target = needle.as_bytes();
        self.entries
            .binary_search_by(|&(off, len)| {
                let s = &self.arena[off as usize..off as usize + len as usize];
                s.cmp(target)
            })
            .is_ok()
    }

    /// Checks whether `domain` or any DNS label-boundary suffix of `domain` is in this set.
    fn matches_suffix(&self, domain: &str) -> bool {
        if self.entries.is_empty() || domain.is_empty() {
            return false;
        }
        if self.contains(domain) {
            return true;
        }
        let bytes = domain.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            if b == b'.' && i + 1 < bytes.len() && self.contains(&domain[i + 1..]) {
                return true;
            }
        }
        false
    }

    fn len(&self) -> usize {
        self.entries.len()
    }
}

/// Compiled matcher for a single GeoSite query (`tag[@attr...]`).
#[derive(Debug, Default)]
pub struct DomainMatcherSet {
    full: CompactDomainSet,
    suffix: CompactDomainSet,
    plain: Box<[Box<str>]>,
    regex: Box<[Regex]>,
}

impl DomainMatcherSet {
    pub fn matches(&self, norm_domain: &str) -> bool {
        if self.full.contains(norm_domain) {
            return true;
        }
        if self.suffix.matches_suffix(norm_domain) {
            return true;
        }
        for kw in self.plain.iter() {
            if norm_domain.contains(kw.as_ref()) {
                return true;
            }
        }
        for re in self.regex.iter() {
            if re.is_match(norm_domain.as_bytes()) {
                return true;
            }
        }
        false
    }

    pub fn rule_count(&self) -> usize {
        self.full.len() + self.suffix.len() + self.plain.len() + self.regex.len()
    }
}

/// In-memory index of loaded GeoSite tags.
#[derive(Debug, Default)]
pub struct GeoSiteDb {
    sets: HashMap<String, DomainMatcherSet>,
    total_tags_in_file: usize,
}

impl GeoSiteDb {
    pub fn empty() -> Self {
        Self::default()
    }

    /// Load GeoSite database from disk.
    /// When `lazy_load` is true, only tags referenced in `needed` are deserialized into RAM.
    pub fn load_from_file(
        path: &Path,
        needed: &[GeoSiteQuery],
        lazy_load: bool,
    ) -> Result<Self> {
        let data = fs::read(path).with_context(|| {
            format!(
                "failed to read geosite database '{}' (hint: run `smartdns update-geo -c <config.toml>` to download it)",
                path.display()
            )
        })?;
        Self::load_from_bytes(&data, needed, lazy_load)
    }

    pub fn load_from_bytes(
        data: &[u8],
        needed: &[GeoSiteQuery],
        lazy_load: bool,
    ) -> Result<Self> {
        // Group requested queries by base tag name
        let mut queries_by_tag: HashMap<String, Vec<GeoSiteQuery>> = HashMap::new();
        for q in needed {
            let entry = queries_by_tag.entry(q.tag.clone()).or_default();
            if !entry.contains(q) {
                entry.push(q.clone());
            }
        }

        let mut reader = ProtoReader::new(data);
        let mut sets: HashMap<String, DomainMatcherSet> = HashMap::new();
        let mut seen_tags: HashSet<String> = HashSet::new();
        let mut total_tags = 0usize;

        while let Some((field_num, wire_type)) = reader.read_tag()? {
            if field_num == 1 && wire_type == 2 {
                let entry_bytes = reader.read_bytes()?;
                total_tags += 1;

                let tag = extract_country_code(entry_bytes)?;
                if tag.is_empty() {
                    continue;
                }
                seen_tags.insert(tag.clone());

                if lazy_load {
                    if let Some(tag_queries) = queries_by_tag.get(&tag) {
                        parse_geosite_entry(entry_bytes, tag_queries, &mut sets)?;
                    }
                } else {
                    let mut tag_queries = queries_by_tag
                        .get(&tag)
                        .cloned()
                        .unwrap_or_default();
                    let base_q = GeoSiteQuery {
                        tag: tag.clone(),
                        attrs: Vec::new(),
                    };
                    if !tag_queries.contains(&base_q) {
                        tag_queries.push(base_q);
                    }
                    parse_geosite_entry(entry_bytes, &tag_queries, &mut sets)?;
                }
            } else {
                reader.skip_field(wire_type)?;
            }
        }

        // Verify every referenced tag actually exists in the file (Fail-Fast!)
        for req_tag in queries_by_tag.keys() {
            if !seen_tags.contains(req_tag) {
                return Err(anyhow!(
                    "GeoSite tag '{req_tag}' referenced in rules was not found in geosite database ({total_tags} tags scanned)"
                ));
            }
        }

        Ok(Self {
            sets,
            total_tags_in_file: total_tags,
        })
    }

    pub fn matches(&self, canonical_key: &str, norm_domain: &str) -> bool {
        self.sets
            .get(canonical_key)
            .map(|s| s.matches(norm_domain))
            .unwrap_or(false)
    }

    pub fn total_tags_in_file(&self) -> usize {
        self.total_tags_in_file
    }

    pub fn loaded_set_count(&self) -> usize {
        self.sets.len()
    }

    pub fn loaded_rule_count(&self) -> usize {
        self.sets.values().map(|s| s.rule_count()).sum()
    }
}

/// Fast scan of a single `GeoSite` message just to extract field 1 (`country_code`).
fn extract_country_code(entry_bytes: &[u8]) -> Result<String> {
    let mut r = ProtoReader::new(entry_bytes);
    while let Some((field_num, wire_type)) = r.read_tag()? {
        if field_num == 1 && wire_type == 2 {
            return Ok(r.read_str()?.trim().to_ascii_lowercase());
        } else {
            r.skip_field(wire_type)?;
        }
    }
    Ok(String::new())
}

struct DomainAccumulator {
    full: Vec<String>,
    suffix: Vec<String>,
    plain: Vec<String>,
    regex: Vec<Regex>,
}

impl DomainAccumulator {
    fn new() -> Self {
        Self {
            full: Vec::new(),
            suffix: Vec::new(),
            plain: Vec::new(),
            regex: Vec::new(),
        }
    }

    fn finish(self) -> DomainMatcherSet {
        let mut plain = self.plain;
        plain.sort_unstable();
        plain.dedup();
        DomainMatcherSet {
            full: CompactDomainSet::from_strings(self.full),
            suffix: CompactDomainSet::from_strings(self.suffix),
            plain: plain.into_iter().map(String::into_boxed_str).collect(),
            regex: self.regex.into_boxed_slice(),
        }
    }
}

fn parse_geosite_entry(
    entry_bytes: &[u8],
    queries: &[GeoSiteQuery],
    out: &mut HashMap<String, DomainMatcherSet>,
) -> Result<()> {
    let mut accs: Vec<DomainAccumulator> = (0..queries.len())
        .map(|_| DomainAccumulator::new())
        .collect();
    let needs_attrs = queries.iter().any(|q| !q.attrs.is_empty());

    let mut r = ProtoReader::new(entry_bytes);
    let mut attr_keys: Vec<String> = Vec::new();

    while let Some((field_num, wire_type)) = r.read_tag()? {
        if field_num == 2 && wire_type == 2 {
            let domain_bytes = r.read_bytes()?;
            attr_keys.clear();

            let (dtype, value) = parse_domain_message(domain_bytes, needs_attrs, &mut attr_keys)?;
            if value.is_empty() {
                continue;
            }

            // Compile regex once if needed by any matching query
            let mut compiled_re: Option<Option<Regex>> = None;

            for (idx, q) in queries.iter().enumerate() {
                if !attrs_match(&q.attrs, &attr_keys) {
                    continue;
                }
                let acc = &mut accs[idx];
                match dtype {
                    0 => {
                        // Plain (substring)
                        acc.plain.push(value.to_ascii_lowercase());
                    }
                    1 => {
                        // Regex (DNS names are ASCII; disable Unicode tables to match minimal regex build)
                        let re_opt = compiled_re.get_or_insert_with(|| {
                            match RegexBuilder::new(value)
                                .unicode(false)
                                .case_insensitive(true)
                                .build()
                            {
                                Ok(re) => Some(re),
                                Err(e) => {
                                    log::debug!("skipping unsupported regex '{value}' in geosite: {e}");
                                    None
                                }
                            }
                        });
                        if let Some(re) = re_opt {
                            acc.regex.push(re.clone());
                        }
                    }
                    2 => {
                        // RootDomain / Suffix
                        let norm = value.trim().trim_end_matches('.').to_ascii_lowercase();
                        if !norm.is_empty() {
                            acc.suffix.push(norm);
                        }
                    }
                    3 => {
                        // Full exact match
                        let norm = value.trim().trim_end_matches('.').to_ascii_lowercase();
                        if !norm.is_empty() {
                            acc.full.push(norm);
                        }
                    }
                    _ => {}
                }
            }
        } else {
            r.skip_field(wire_type)?;
        }
    }

    for (q, acc) in queries.iter().zip(accs.into_iter()) {
        out.insert(q.canonical_key(), acc.finish());
    }
    Ok(())
}

fn parse_domain_message<'a>(
    bytes: &'a [u8],
    parse_attrs: bool,
    attr_keys: &mut Vec<String>,
) -> Result<(u64, &'a str)> {
    let mut r = ProtoReader::new(bytes);
    let mut dtype = 0u64; // protobuf3 default = Plain (0)
    let mut value = "";

    while let Some((field_num, wire_type)) = r.read_tag()? {
        match (field_num, wire_type) {
            (1, 0) => dtype = r.read_varint()?,
            (2, 2) => value = r.read_str()?,
            (3, 2) if parse_attrs => {
                let attr_bytes = r.read_bytes()?;
                if let Some(key) = parse_attribute_message(attr_bytes)? {
                    attr_keys.push(key);
                }
            }
            _ => r.skip_field(wire_type)?,
        }
    }
    Ok((dtype, value))
}

fn parse_attribute_message(bytes: &[u8]) -> Result<Option<String>> {
    let mut r = ProtoReader::new(bytes);
    let mut key: Option<String> = None;
    let mut bool_val: Option<bool> = None;

    while let Some((field_num, wire_type)) = r.read_tag()? {
        match (field_num, wire_type) {
            (1, 2) => key = Some(r.read_str()?.trim().to_ascii_lowercase()),
            (2, 0) => bool_val = Some(r.read_varint()? != 0),
            _ => r.skip_field(wire_type)?,
        }
    }
    // If bool_value is explicitly false, attribute is inactive
    if bool_val == Some(false) {
        return Ok(None);
    }
    Ok(key)
}

fn attrs_match(filters: &[(String, bool)], present_keys: &[String]) -> bool {
    for (key, must_be_present) in filters {
        let has = present_keys.iter().any(|k| k == key);
        if has != *must_be_present {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::geo::protobuf::encode::*;

    pub fn build_test_geosite_bytes() -> Vec<u8> {
        let mut list = Vec::new();

        // Entry 1: CN
        let mut cn_entry = Vec::new();
        write_bytes_field(&mut cn_entry, 1, b"CN");

        // baidu.com (suffix = 2)
        let mut d1 = Vec::new();
        write_varint_field(&mut d1, 1, 2);
        write_bytes_field(&mut d1, 2, b"baidu.com");
        write_bytes_field(&mut cn_entry, 2, &d1);

        // exact.cn (full = 3)
        let mut d2 = Vec::new();
        write_varint_field(&mut d2, 1, 3);
        write_bytes_field(&mut d2, 2, b"exact.cn");
        write_bytes_field(&mut cn_entry, 2, &d2);

        // regex ^cdn[0-9]+\.test\.cn$ (regex = 1)
        let mut d3 = Vec::new();
        write_varint_field(&mut d3, 1, 1);
        write_bytes_field(&mut d3, 2, b"^cdn[0-9]+\\.test\\.cn$");
        write_bytes_field(&mut cn_entry, 2, &d3);

        write_bytes_field(&mut list, 1, &cn_entry);

        // Entry 2: GOOGLE with @cn attribute on google.cn
        let mut g_entry = Vec::new();
        write_bytes_field(&mut g_entry, 1, b"GOOGLE");

        let mut dg1 = Vec::new();
        write_varint_field(&mut dg1, 1, 2);
        write_bytes_field(&mut dg1, 2, b"google.cn");
        let mut attr = Vec::new();
        write_bytes_field(&mut attr, 1, b"cn");
        write_varint_field(&mut attr, 2, 1);
        write_bytes_field(&mut dg1, 3, &attr);
        write_bytes_field(&mut g_entry, 2, &dg1);

        let mut dg2 = Vec::new();
        write_varint_field(&mut dg2, 1, 2);
        write_bytes_field(&mut dg2, 2, b"google.com");
        write_bytes_field(&mut g_entry, 2, &dg2);

        write_bytes_field(&mut list, 1, &g_entry);

        // Entry 3: UNUSED tag (should be skipped in lazy mode)
        let mut unused = Vec::new();
        write_bytes_field(&mut unused, 1, b"UNUSED-TAG");
        let mut du = Vec::new();
        write_varint_field(&mut du, 1, 2);
        write_bytes_field(&mut du, 2, b"unused.example");
        write_bytes_field(&mut unused, 2, &du);
        write_bytes_field(&mut list, 1, &unused);

        list
    }

    #[test]
    fn test_lazy_load_and_matching() {
        let data = build_test_geosite_bytes();
        let q_cn = GeoSiteQuery::parse("CN").unwrap();
        let q_g_cn = GeoSiteQuery::parse("google@cn").unwrap();
        let q_g_not_cn = GeoSiteQuery::parse("google@!cn").unwrap();

        let db = GeoSiteDb::load_from_bytes(
            &data,
            &[q_cn.clone(), q_g_cn.clone(), q_g_not_cn.clone()],
            true,
        )
        .unwrap();

        assert_eq!(db.total_tags_in_file(), 3);
        assert_eq!(db.loaded_set_count(), 3);

        // CN checks
        assert!(db.matches(&q_cn.canonical_key(), "baidu.com"));
        assert!(db.matches(&q_cn.canonical_key(), "www.baidu.com"));
        assert!(!db.matches(&q_cn.canonical_key(), "evilbaidu.com"));
        assert!(db.matches(&q_cn.canonical_key(), "exact.cn"));
        assert!(!db.matches(&q_cn.canonical_key(), "sub.exact.cn"));
        assert!(db.matches(&q_cn.canonical_key(), "cdn42.test.cn"));

        // Attribute checks
        assert!(db.matches(&q_g_cn.canonical_key(), "maps.google.cn"));
        assert!(!db.matches(&q_g_cn.canonical_key(), "www.google.com"));
        assert!(db.matches(&q_g_not_cn.canonical_key(), "www.google.com"));
        assert!(!db.matches(&q_g_not_cn.canonical_key(), "maps.google.cn"));
    }

    #[test]
    fn test_missing_tag_fails_fast() {
        let data = build_test_geosite_bytes();
        let q = GeoSiteQuery::parse("NONEXISTENT").unwrap();
        assert!(GeoSiteDb::load_from_bytes(&data, &[q], true).is_err());
    }
}

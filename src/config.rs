use crate::dns::types::parse_qtype;
use crate::geo::geosite::GeoSiteQuery;
use crate::logging::{parse_level_filter, LogSettings};
use crate::netutil::{parse_host_port, parse_ip_socket_addr, IpCidr};
use crate::rules::parser::{parse_rule, Action, Matcher, ParsedRule};
use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

pub const DEFAULT_GEOSITE_URL: &str =
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat";
pub const DEFAULT_GEOSITE_SHA256_URL: &str =
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat.sha256sum";

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RawConfig {
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub log: LogConfig,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub geo: GeoConfig,
    #[serde(default)]
    pub bootstrap: BootstrapConfig,
    #[serde(default)]
    pub upstreams: HashMap<String, UpstreamGroupConfig>,
    #[serde(default)]
    pub routing: RoutingConfig,
    /// Optional top-level rules list (for minimal configs written before any [section]).
    #[serde(default)]
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RoutingConfig {
    pub rules: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ServerConfig {
    pub listen: Vec<String>,
    pub protocols: Vec<String>,
    pub allow_clients: Vec<String>,
    pub block_qtypes: Vec<String>,
    pub workers: usize,
    pub max_inflight: usize,
    pub static_ttl: u32,
    pub edns_udp_size: u16,
    pub rebind_protection: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: vec!["127.0.35.53:53".to_string()],
            protocols: vec!["udp".to_string(), "tcp".to_string()],
            allow_clients: vec![
                "127.0.0.0/8".to_string(),
                "::1/128".to_string(),
                "10.0.0.0/8".to_string(),
                "172.16.0.0/12".to_string(),
                "192.168.0.0/16".to_string(),
            ],
            block_qtypes: Vec::new(),
            workers: 2,
            max_inflight: 512,
            static_ttl: 300,
            edns_udp_size: 1232,
            rebind_protection: false,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LogConfig {
    pub level: String,
    pub query_log: bool,
    pub file: String,
    pub max_size_mb: u64,
    pub max_backups: usize,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            query_log: false,
            file: String::new(),
            max_size_mb: 10,
            max_backups: 3,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CacheConfig {
    pub enabled: bool,
    pub max_entries: usize,
    pub min_ttl: u32,
    pub max_ttl: u32,
    pub negative_ttl: u32,
    pub serve_stale: bool,
    pub stale_ttl: u32,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_entries: 4096,
            min_ttl: 60,
            max_ttl: 86400,
            negative_ttl: 60,
            serve_stale: true,
            stale_ttl: 3600,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeoConfig {
    pub geosite: String,
    pub lazy_load: bool,
    pub update_url: String,
    pub sha256_url: String,
    pub proxy: Option<String>,
}

impl Default for GeoConfig {
    fn default() -> Self {
        Self {
            geosite: "geosite.dat".to_string(),
            lazy_load: true,
            update_url: DEFAULT_GEOSITE_URL.to_string(),
            sha256_url: DEFAULT_GEOSITE_SHA256_URL.to_string(),
            proxy: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BootstrapConfig {
    pub servers: Vec<String>,
    pub timeout_ms: u64,
}

impl Default for BootstrapConfig {
    fn default() -> Self {
        Self {
            servers: vec!["223.5.5.5:53".to_string(), "119.29.29.29:53".to_string()],
            timeout_ms: 3000,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum UpstreamStrategy {
    #[default]
    Fastest,
    Fallback,
    RoundRobin,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum UpstreamServerEntry {
    Url(String),
    Detailed {
        url: String,
        #[serde(default)]
        ip: Option<String>,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamGroupConfig {
    #[serde(default)]
    pub strategy: UpstreamStrategy,
    #[serde(default = "default_upstream_timeout")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub proxy: Option<String>,
    pub servers: Vec<UpstreamServerEntry>,
}

fn default_upstream_timeout() -> u64 {
    3000
}

/// Validated, parsed representation of a server endpoint.
#[derive(Debug, Clone)]
pub enum UpstreamEndpoint {
    Udp {
        host: String,
        port: u16,
        pinned_ip: Option<IpAddr>,
    },
    Tcp {
        host: String,
        port: u16,
        pinned_ip: Option<IpAddr>,
    },
    Dot {
        host: String,
        port: u16,
        pinned_ip: Option<IpAddr>,
    },
    Doh {
        host: String,
        port: u16,
        path: String,
        pinned_ip: Option<IpAddr>,
    },
}

impl UpstreamEndpoint {
    pub fn parse(entry: &UpstreamServerEntry) -> Result<Self> {
        let (raw_url, pinned_ip_str) = match entry {
            UpstreamServerEntry::Url(u) => (u.trim(), None),
            UpstreamServerEntry::Detailed { url, ip } => (url.trim(), ip.as_deref()),
        };

        let pinned_ip = match pinned_ip_str {
            Some(s) if !s.trim().is_empty() => Some(
                s.trim()
                    .parse::<IpAddr>()
                    .map_err(|_| anyhow!("invalid pinned IP '{s}' for upstream '{raw_url}'"))?,
            ),
            _ => None,
        };

        if let Some(rest) = raw_url.strip_prefix("udp://") {
            let (host, port) = parse_host_port(rest, 53)?;
            return Ok(Self::Udp {
                host,
                port,
                pinned_ip,
            });
        }
        if let Some(rest) = raw_url.strip_prefix("tcp://") {
            let (host, port) = parse_host_port(rest, 53)?;
            return Ok(Self::Tcp {
                host,
                port,
                pinned_ip,
            });
        }
        if let Some(rest) = raw_url.strip_prefix("tls://") {
            let (host, port) = parse_host_port(rest, 853)?;
            return Ok(Self::Dot {
                host,
                port,
                pinned_ip,
            });
        }
        if let Some(rest) = raw_url.strip_prefix("https://") {
            let (authority, path) = match rest.find('/') {
                Some(idx) => (&rest[..idx], rest[idx..].to_string()),
                None => (rest, "/dns-query".to_string()),
            };
            let (host, port) = parse_host_port(authority, 443)?;
            return Ok(Self::Doh {
                host,
                port,
                path,
                pinned_ip,
            });
        }
        if raw_url.contains("://") {
            bail!("unsupported upstream protocol in '{raw_url}' (supported: udp://, tcp://, tls://, https://)");
        }

        // Bare IP / IP:port defaults to udp://...:53
        let (host, port) = parse_host_port(raw_url, 53)?;
        Ok(Self::Udp {
            host,
            port,
            pinned_ip,
        })
    }

    pub fn display_label(&self) -> String {
        match self {
            Self::Udp { host, port, .. } => format!("udp://{host}:{port}"),
            Self::Tcp { host, port, .. } => format!("tcp://{host}:{port}"),
            Self::Dot { host, port, .. } => format!("tls://{host}:{port}"),
            Self::Doh {
                host, port, path, ..
            } => format!("https://{host}:{port}{path}"),
        }
    }
}

#[derive(Debug, Clone)]
pub enum ProxyConfig {
    Socks5 {
        host: String,
        port: u16,
        auth: Option<(String, String)>,
    },
    Http {
        host: String,
        port: u16,
        auth: Option<(String, String)>,
    },
}

impl ProxyConfig {
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim();
        let (is_socks, rest) = if let Some(r) = s.strip_prefix("socks5://") {
            (true, r)
        } else if let Some(r) = s.strip_prefix("socks5h://") {
            (true, r)
        } else if let Some(r) = s.strip_prefix("http://") {
            (false, r)
        } else {
            bail!("unsupported proxy scheme in '{s}' (supported: socks5://, http://)");
        };

        let rest = rest.trim_end_matches('/');
        let (auth, hostport) = match rest.rsplit_once('@') {
            Some((userinfo, hp)) => {
                let (u, p) = userinfo
                    .split_once(':')
                    .ok_or_else(|| anyhow!("proxy credentials must be user:pass in '{s}'"))?;
                (Some((u.to_string(), p.to_string())), hp)
            }
            None => (None, rest),
        };

        let default_port = if is_socks { 1080 } else { 8080 };
        let (host, port) = parse_host_port(hostport, default_port)?;
        if is_socks {
            Ok(Self::Socks5 { host, port, auth })
        } else {
            Ok(Self::Http { host, port, auth })
        }
    }
}

#[derive(Debug, Clone)]
pub struct ValidatedUpstreamGroup {
    pub name: String,
    pub strategy: UpstreamStrategy,
    pub timeout_ms: u64,
    pub proxy: Option<ProxyConfig>,
    pub endpoints: Vec<UpstreamEndpoint>,
}

/// Fully validated runtime configuration with resolved paths.
#[derive(Debug, Clone)]
pub struct ValidatedConfig {
    pub config_path: PathBuf,
    pub listen_addrs: Vec<SocketAddr>,
    pub enable_udp: bool,
    pub enable_tcp: bool,
    pub allow_clients: Vec<IpCidr>,
    pub block_qtypes: Vec<u16>,
    pub workers: usize,
    pub max_inflight: usize,
    pub static_ttl: u32,
    pub edns_udp_size: u16,
    pub rebind_protection: bool,
    pub log_level: log::LevelFilter,
    pub query_log: bool,
    pub log_file: Option<PathBuf>,
    pub log_max_size_bytes: u64,
    pub log_max_backups: usize,
    pub cache: CacheConfig,
    pub geosite_path: PathBuf,
    pub geo_lazy_load: bool,
    pub geo_update_url: String,
    pub geo_sha256_url: String,
    pub geo_proxy: Option<ProxyConfig>,
    pub bootstrap_servers: Vec<SocketAddr>,
    pub bootstrap_timeout_ms: u64,
    pub upstreams: HashMap<String, ValidatedUpstreamGroup>,
    pub rules: Vec<ParsedRule>,
    pub referenced_geosites: Vec<GeoSiteQuery>,
    pub warnings: Vec<String>,
}

impl ValidatedConfig {
    pub fn load_from_path(path: &Path) -> Result<Self> {
        let abs_path = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .unwrap_or_else(|_| PathBuf::from("."))
                .join(path)
        };
        let content = fs::read_to_string(&abs_path)
            .with_context(|| format!("failed to read config file '{}'", abs_path.display()))?;
        let base_dir = abs_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        Self::parse_toml(&content, abs_path, base_dir)
    }

    pub fn parse_toml(content: &str, config_path: PathBuf, base_dir: PathBuf) -> Result<Self> {
        let raw: RawConfig = toml::from_str(content)
            .with_context(|| format!("failed to parse TOML in '{}'", config_path.display()))?;
        Self::validate(raw, config_path, base_dir)
    }

    fn validate(raw: RawConfig, config_path: PathBuf, base_dir: PathBuf) -> Result<Self> {
        let mut warnings = Vec::new();

        // Listen addresses
        if raw.server.listen.is_empty() {
            bail!("server.listen must specify at least one listen address");
        }
        let mut listen_addrs = Vec::with_capacity(raw.server.listen.len());
        for addr_str in &raw.server.listen {
            let sa = parse_ip_socket_addr(addr_str, 53)
                .with_context(|| format!("invalid server.listen address '{addr_str}'"))?;
            listen_addrs.push(sa);
        }

        // Protocols
        let mut enable_udp = false;
        let mut enable_tcp = false;
        for proto in &raw.server.protocols {
            match proto.trim().to_ascii_lowercase().as_str() {
                "udp" => enable_udp = true,
                "tcp" => enable_tcp = true,
                other => bail!("unsupported server protocol '{other}' (expected 'udp' or 'tcp')"),
            }
        }
        if !enable_udp && !enable_tcp {
            bail!("server.protocols must enable at least one of 'udp' or 'tcp'");
        }

        // ACL
        let mut allow_clients = Vec::with_capacity(raw.server.allow_clients.len());
        for cidr_str in &raw.server.allow_clients {
            allow_clients.push(IpCidr::parse(cidr_str)?);
        }
        if allow_clients.is_empty() && listen_addrs.iter().any(|a| !a.ip().is_loopback()) {
            warnings.push(
                "listening on non-loopback interface with empty server.allow_clients; consider restricting allow_clients to prevent open-resolver abuse".to_string(),
            );
        }

        // Global blocked QTYPEs
        let mut block_qtypes = Vec::with_capacity(raw.server.block_qtypes.len());
        for qt_str in &raw.server.block_qtypes {
            let qt = parse_qtype(qt_str)
                .with_context(|| format!("invalid entry in server.block_qtypes: '{qt_str}'"))?;
            if !block_qtypes.contains(&qt) {
                block_qtypes.push(qt);
            }
        }

        let max_inflight = raw.server.max_inflight.max(1);
        let edns_udp_size = raw.server.edns_udp_size.clamp(512, 4096);

        // Logging
        let log_level = parse_level_filter(&raw.log.level)?;
        let log_file = if raw.log.file.trim().is_empty() {
            None
        } else {
            Some(resolve_rel_path(&base_dir, raw.log.file.trim()))
        };

        // Geo
        let geosite_path = resolve_rel_path(&base_dir, raw.geo.geosite.trim());
        let geo_proxy = match raw.geo.proxy.as_deref() {
            Some(p) if !p.trim().is_empty() => Some(ProxyConfig::parse(p)?),
            _ => None,
        };

        // Bootstrap DNS (pure IPs only!)
        let mut bootstrap_servers = Vec::with_capacity(raw.bootstrap.servers.len());
        for bs in &raw.bootstrap.servers {
            let sa = parse_ip_socket_addr(bs, 53).with_context(|| {
                format!("bootstrap.servers entry '{bs}' must be a pure IP address (not hostname)")
            })?;
            bootstrap_servers.push(sa);
        }

        // Upstreams
        let mut upstreams = HashMap::new();
        for (name, grp) in raw.upstreams {
            if grp.servers.is_empty() {
                bail!("upstream group '{name}' must define at least one server");
            }
            let proxy = match grp.proxy.as_deref() {
                Some(p) if !p.trim().is_empty() => Some(ProxyConfig::parse(p)?),
                _ => None,
            };
            let mut endpoints = Vec::with_capacity(grp.servers.len());
            for entry in &grp.servers {
                let ep = UpstreamEndpoint::parse(entry)
                    .with_context(|| format!("invalid server in [upstreams.{name}]"))?;
                if matches!(ep, UpstreamEndpoint::Udp { .. }) && proxy.is_some() {
                    warnings.push(format!(
                        "upstream '{name}' defines a proxy, which applies to tcp/tls/https servers (UDP '{}' connects directly)",
                        ep.display_label()
                    ));
                }
                endpoints.push(ep);
            }
            upstreams.insert(
                name.clone(),
                ValidatedUpstreamGroup {
                    name,
                    strategy: grp.strategy,
                    timeout_ms: grp.timeout_ms.max(200),
                    proxy,
                    endpoints,
                },
            );
        }

        // Rules (accept either [routing].rules or top-level rules, not both)
        let raw_rules = match (raw.rules.is_empty(), raw.routing.rules.is_empty()) {
            (false, false) => {
                bail!("define rules either under `[routing]` or at top-level, not both")
            }
            (true, false) => raw.routing.rules,
            _ => raw.rules,
        };

        let mut rules = Vec::with_capacity(raw_rules.len());
        let mut referenced_geosites: Vec<GeoSiteQuery> = Vec::new();
        let mut has_catch_all = false;

        for (i, rule_str) in raw_rules.iter().enumerate() {
            let parsed = parse_rule(rule_str)
                .with_context(|| format!("failed to parse rule #{}", i + 1))?;

            if matches!(parsed.matcher, Matcher::Any) && parsed.qtypes.is_none() {
                has_catch_all = true;
            }
            if let Matcher::GeoSite(ref q) = parsed.matcher {
                if !referenced_geosites.contains(q) {
                    referenced_geosites.push(q.clone());
                }
            }
            if let Action::Upstream(ref up_name) = parsed.action {
                if !upstreams.contains_key(up_name) {
                    bail!(
                        "rule #{} ('{}') references undefined upstream group '{up_name}'",
                        i + 1,
                        parsed.raw
                    );
                }
            }
            rules.push(parsed);
        }

        if rules.is_empty() {
            warnings.push("no rules configured; all queries will return REFUSED".to_string());
        } else if !has_catch_all {
            warnings.push(
                "no catch-all rule (e.g. ',,DEFAULT') configured; unmatched queries will return REFUSED".to_string(),
            );
        }

        Ok(Self {
            config_path,
            listen_addrs,
            enable_udp,
            enable_tcp,
            allow_clients,
            block_qtypes,
            workers: raw.server.workers,
            max_inflight,
            static_ttl: raw.server.static_ttl,
            edns_udp_size,
            rebind_protection: raw.server.rebind_protection,
            log_level,
            query_log: raw.log.query_log,
            log_file,
            log_max_size_bytes: raw.log.max_size_mb.saturating_mul(1024 * 1024),
            log_max_backups: raw.log.max_backups,
            cache: raw.cache,
            geosite_path,
            geo_lazy_load: raw.geo.lazy_load,
            geo_update_url: raw.geo.update_url,
            geo_sha256_url: raw.geo.sha256_url,
            geo_proxy,
            bootstrap_servers,
            bootstrap_timeout_ms: raw.bootstrap.timeout_ms.max(200),
            upstreams,
            rules,
            referenced_geosites,
            warnings,
        })
    }

    pub fn log_settings(&self) -> LogSettings {
        LogSettings {
            level: self.log_level,
            query_log: self.query_log,
            file: self.log_file.clone(),
            max_size_bytes: self.log_max_size_bytes,
            max_backups: self.log_max_backups,
        }
    }
}

fn resolve_rel_path(base_dir: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_example_config() {
        let content = include_str!("../config.example.toml");
        let cfg = ValidatedConfig::parse_toml(
            content,
            PathBuf::from("/etc/smartdns/config.toml"),
            PathBuf::from("/etc/smartdns"),
        )
        .unwrap();
        assert_eq!(cfg.listen_addrs.len(), 1);
        assert_eq!(cfg.listen_addrs[0].to_string(), "127.0.35.53:53");
        assert!(cfg.upstreams.contains_key("UPSTREAM1"));
        assert!(cfg.upstreams.contains_key("DEFAULT"));
        assert_eq!(cfg.referenced_geosites.len(), 1);
        assert_eq!(cfg.referenced_geosites[0].tag, "cn");
        assert_eq!(cfg.geosite_path, PathBuf::from("/etc/smartdns/geosite.dat"));
    }

    #[test]
    fn test_undefined_upstream_fails_fast() {
        let toml_str = r#"
rules = [",,NO_SUCH_UPSTREAM"]
"#;
        assert!(ValidatedConfig::parse_toml(
            toml_str,
            PathBuf::from("config.toml"),
            PathBuf::from("."),
        )
        .is_err());
    }
}

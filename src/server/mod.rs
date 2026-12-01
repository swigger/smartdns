pub mod tcp;
pub mod udp;

use crate::cache::{CacheKey, CacheLookup, DnsCache, FlightRole};
use crate::config::ValidatedConfig;
use crate::dns::types::*;
use crate::dns::wire::{
    build_minimal_error, build_static_response, inspect_response, parse_query,
    prepare_reply_from_raw, ParsedQuery,
};
use crate::geo::geosite::GeoSiteDb;
use crate::logging;
use crate::netutil::is_private_or_loopback;
use crate::rules::engine::RuleEngine;
use crate::rules::parser::Action;
use crate::upstream::UpstreamManager;
use anyhow::{anyhow, Result};
#[cfg(test)]
use rustls::ClientConfig;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tokio::sync::{watch, Semaphore};

pub struct RuntimeState {
    pub config: ValidatedConfig,
    pub rules: RuleEngine,
    pub upstreams: UpstreamManager,
    pub cache: Arc<DnsCache>,
    pub inflight: Arc<Semaphore>,
}

impl RuntimeState {
    pub fn build(cfg: ValidatedConfig) -> Result<Self> {
        let geosite = load_geosite_if_needed(&cfg)?;
        let upstreams = UpstreamManager::from_config(&cfg)?;
        let cache = Arc::new(DnsCache::new(cfg.cache.clone()));
        let inflight = Arc::new(Semaphore::new(cfg.max_inflight));
        let rules = RuleEngine::new(cfg.rules.clone(), geosite);
        Ok(Self {
            config: cfg,
            rules,
            upstreams,
            cache,
            inflight,
        })
    }

    #[cfg(test)]
    pub fn build_with_tls(
        cfg: ValidatedConfig,
        geosite: GeoSiteDb,
        dot_tls: Arc<ClientConfig>,
        doh_tls: Arc<ClientConfig>,
    ) -> Result<Self> {
        let upstreams = UpstreamManager::from_config_with_tls(&cfg, dot_tls, doh_tls)?;
        let cache = Arc::new(DnsCache::new(cfg.cache.clone()));
        let inflight = Arc::new(Semaphore::new(cfg.max_inflight));
        let rules = RuleEngine::new(cfg.rules.clone(), geosite);
        Ok(Self {
            config: cfg,
            rules,
            upstreams,
            cache,
            inflight,
        })
    }
}

pub fn load_geosite_if_needed(cfg: &ValidatedConfig) -> Result<GeoSiteDb> {
    if cfg.referenced_geosites.is_empty() {
        return Ok(GeoSiteDb::empty());
    }
    let db = GeoSiteDb::load_from_file(
        &cfg.geosite_path,
        &cfg.referenced_geosites,
        cfg.geo_lazy_load,
    )?;
    log::info!(
        "loaded geosite database '{}': {} referenced set(s), {} domain rules (out of {} tags in file)",
        cfg.geosite_path.display(),
        db.loaded_set_count(),
        db.loaded_rule_count(),
        db.total_tags_in_file()
    );
    Ok(db)
}

pub type SharedState = Arc<RwLock<Arc<RuntimeState>>>;

pub fn read_state(shared: &SharedState) -> Arc<RuntimeState> {
    shared
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
}

/// Run all configured UDP/TCP listeners until `shutdown_rx` triggers.
pub async fn run_server(
    initial_state: Arc<RuntimeState>,
    config_path: PathBuf,
    mut shutdown_rx: watch::Receiver<bool>,
) -> Result<()> {
    let listen_addrs = initial_state.config.listen_addrs.clone();
    let enable_udp = initial_state.config.enable_udp;
    let enable_tcp = initial_state.config.enable_tcp;

    let shared: SharedState = Arc::new(RwLock::new(initial_state));

    let mut tasks = Vec::new();
    for addr in listen_addrs {
        if enable_udp {
            let sock = udp::bind_udp(addr)?;
            let st = Arc::clone(&shared);
            let rx = shutdown_rx.clone();
            log::info!("listening on udp://{addr}");
            tasks.push(tokio::spawn(async move {
                udp::serve_udp(sock, st, rx).await;
            }));
        }
        if enable_tcp {
            let listener = tcp::bind_tcp(addr)?;
            let st = Arc::clone(&shared);
            let rx = shutdown_rx.clone();
            log::info!("listening on tcp://{addr}");
            tasks.push(tokio::spawn(async move {
                tcp::serve_tcp(listener, st, rx).await;
            }));
        }
    }

    // Unix SIGHUP hot-reload watcher
    #[cfg(unix)]
    {
        let reload_shared = Arc::clone(&shared);
        let reload_cfg_path = config_path.clone();
        let mut reload_shutdown = shutdown_rx.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            let Ok(mut sighup) = signal(SignalKind::hangup()) else {
                return;
            };
            loop {
                tokio::select! {
                    _ = sighup.recv() => {
                        log::info!("received SIGHUP, reloading configuration and geosite.dat...");
                        match reload_runtime(&reload_cfg_path, &reload_shared) {
                            Ok(()) => log::info!("configuration reloaded successfully"),
                            Err(e) => log::error!("configuration reload failed (keeping previous state): {e:#}"),
                        }
                    }
                    _ = reload_shutdown.changed() => {
                        if *reload_shutdown.borrow() {
                            break;
                        }
                    }
                }
            }
        });
    }

    let _ = config_path;

    // Wait for shutdown notification
    while !*shutdown_rx.borrow() {
        if shutdown_rx.changed().await.is_err() {
            break;
        }
    }

    log::info!("shutting down SmartDNS listeners...");
    for handle in tasks {
        let _ = handle.await;
    }
    log::info!("SmartDNS stopped cleanly");
    Ok(())
}

#[cfg(unix)]
fn reload_runtime(config_path: &PathBuf, shared: &SharedState) -> Result<()> {
    let new_cfg = ValidatedConfig::load_from_path(config_path)?;
    for w in &new_cfg.warnings {
        log::warn!("config warning: {w}");
    }
    let old_state = read_state(shared);
    if new_cfg.listen_addrs != old_state.config.listen_addrs
        || new_cfg.enable_udp != old_state.config.enable_udp
        || new_cfg.enable_tcp != old_state.config.enable_tcp
    {
        log::warn!("listen addresses or protocols changed in config; restart required to apply listener changes");
    }
    logging::init(new_cfg.log_settings())?;
    let new_state = Arc::new(RuntimeState::build(new_cfg)?);
    if let Ok(mut guard) = shared.write() {
        *guard = new_state;
    }
    Ok(())
}

/// Core DNS request handling pipeline shared by both UDP and TCP servers.
pub async fn handle_dns_packet(
    state: Arc<RuntimeState>,
    raw: &[u8],
    peer_ip: IpAddr,
    is_tcp: bool,
) -> Option<Vec<u8>> {
    let start = Instant::now();

    // 1. Client ACL check
    if !state.config.allow_clients.is_empty()
        && !state
            .config
            .allow_clients
            .iter()
            .any(|cidr| cidr.contains(peer_ip))
    {
        log::debug!("refused DNS query from unauthorized client {peer_ip}");
        return build_minimal_error(raw, RCODE_REFUSED);
    }

    // 2. Concurrency / DoS shedding
    let Ok(_permit) = Arc::clone(&state.inflight).try_acquire_owned() else {
        log::warn!("max_inflight ({}) reached, returning SERVFAIL to {peer_ip}", state.config.max_inflight);
        return build_minimal_error(raw, RCODE_SERVFAIL);
    };

    // 3. Parse incoming query
    let query = match parse_query(raw) {
        Ok(q) => q,
        Err(e) => {
            log::debug!("malformed DNS packet from {peer_ip}: {e}");
            return build_minimal_error(raw, RCODE_FORMERR);
        }
    };

    let edns_size = state.config.edns_udp_size;

    // Only standard QUERY (opcode 0) is implemented
    if query.header.opcode() != 0 {
        return Some(build_static_response(
            &query,
            RCODE_NOTIMP,
            &[],
            0,
            edns_size,
        ));
    }

    // 4. Global QTYPE blocking (e.g. server.block_qtypes = ["AAAA"])
    if state.config.block_qtypes.contains(&query.qtype) {
        let resp = build_static_response(&query, RCODE_NOERROR, &[], 0, edns_size);
        log_query(
            peer_ip,
            &query,
            "server.block_qtypes",
            "NODATA",
            RCODE_NOERROR,
            false,
            start,
        );
        return Some(resp);
    }

    // 5. Ordered rule evaluation (first match wins)
    let Some(matched) = state.rules.match_query(&query.norm_qname, query.qtype) else {
        let resp = build_static_response(&query, RCODE_REFUSED, &[], 0, edns_size);
        log_query(peer_ip, &query, "<unmatched>", "REFUSED", RCODE_REFUSED, false, start);
        return Some(resp);
    };

    let rule_raw = matched.rule_raw;
    let action = matched.action.clone();

    match action {
        Action::StaticIps(ips) => {
            let resp = build_static_response(
                &query,
                RCODE_NOERROR,
                &ips,
                state.config.static_ttl,
                edns_size,
            );
            log_query(peer_ip, &query, rule_raw, "STATIC", RCODE_NOERROR, false, start);
            Some(resp)
        }
        Action::NxDomain => {
            let resp = build_static_response(&query, RCODE_NXDOMAIN, &[], 0, edns_size);
            log_query(peer_ip, &query, rule_raw, "NXDOMAIN", RCODE_NXDOMAIN, false, start);
            Some(resp)
        }
        Action::NoData => {
            let resp = build_static_response(&query, RCODE_NOERROR, &[], 0, edns_size);
            log_query(peer_ip, &query, rule_raw, "NODATA", RCODE_NOERROR, false, start);
            Some(resp)
        }
        Action::Refused => {
            let resp = build_static_response(&query, RCODE_REFUSED, &[], 0, edns_size);
            log_query(peer_ip, &query, rule_raw, "REFUSED", RCODE_REFUSED, false, start);
            Some(resp)
        }
        Action::Upstream(group_name) => {
            let resp = resolve_via_upstream(
                Arc::clone(&state),
                &query,
                &group_name,
                rule_raw,
                peer_ip,
                is_tcp,
                start,
            )
            .await;
            Some(resp)
        }
    }
}

async fn resolve_via_upstream(
    state: Arc<RuntimeState>,
    query: &ParsedQuery,
    group_name: &str,
    rule_raw: &str,
    peer_ip: IpAddr,
    is_tcp: bool,
    start: Instant,
) -> Vec<u8> {
    let edns_size = state.config.edns_udp_size;
    let max_udp_size = if is_tcp {
        None
    } else {
        Some(
            query
                .edns_udp_size
                .map(|s| s.min(edns_size) as usize)
                .unwrap_or(512),
        )
    };

    let cache_key = CacheKey {
        norm_qname: query.norm_qname.clone(),
        qtype: query.qtype,
        qclass: query.qclass,
    };

    // 1. Check cache
    match state.cache.lookup(&cache_key) {
        CacheLookup::Fresh {
            raw_resp,
            elapsed_secs,
        } => {
            if let Ok(reply) = prepare_reply_from_raw(
                &raw_resp,
                query,
                elapsed_secs,
                None,
                max_udp_size,
                edns_size,
            ) {
                let rcode = DnsHeader::parse(&reply).map(|h| h.rcode()).unwrap_or(0);
                log_query(peer_ip, query, rule_raw, group_name, rcode, true, start);
                return reply;
            }
        }
        CacheLookup::Stale { raw_resp } => {
            // Trigger at most one async background refresh
            if let Some(refresh_guard) = state.cache.try_begin_stale_refresh(cache_key.clone()) {
                let bg_state = Arc::clone(&state);
                let bg_qname = query.norm_qname.clone();
                let bg_qtype = query.qtype;
                let bg_qclass = query.qclass;
                let bg_cd = query.header.cd();
                let bg_do = query.edns_do;
                let bg_group = group_name.to_string();
                let bg_key = cache_key.clone();
                tokio::spawn(async move {
                    let _guard = refresh_guard;
                    let _ = fetch_and_cache(
                        &bg_state,
                        &bg_group,
                        &bg_key,
                        &bg_qname,
                        bg_qtype,
                        bg_qclass,
                        bg_cd,
                        bg_do,
                    )
                    .await;
                });
            }
            if let Ok(reply) =
                prepare_reply_from_raw(&raw_resp, query, 0, Some(5), max_udp_size, edns_size)
            {
                let rcode = DnsHeader::parse(&reply).map(|h| h.rcode()).unwrap_or(0);
                log_query(peer_ip, query, rule_raw, group_name, rcode, true, start);
                return reply;
            }
        }
        CacheLookup::Miss => {}
    }

    // 2. Singleflight deduplication
    let raw_result = match state.cache.enter_flight(cache_key.clone()) {
        FlightRole::Follower(follower) => follower.wait().await.map_err(|e| anyhow!(e)),
        FlightRole::Leader(leader) => {
            let res = fetch_and_cache(
                &state,
                group_name,
                &cache_key,
                &query.norm_qname,
                query.qtype,
                query.qclass,
                query.header.cd(),
                query.edns_do,
            )
            .await;
            match &res {
                Ok(raw) => leader.complete(Ok(Arc::clone(raw))),
                Err(e) => leader.complete(Err(e.to_string())),
            }
            res
        }
    };

    match raw_result {
        Ok(raw_resp) => {
            // Optional DNS rebinding protection on upstream answers
            if state.config.rebind_protection {
                if let Ok(meta) = inspect_response(&raw_resp, None, None, None) {
                    if meta.ips.iter().any(|&ip| is_private_or_loopback(ip)) {
                        log::warn!(
                            "rebind protection blocked private IP response for '{}' from upstream '{}'",
                            query.norm_qname,
                            group_name
                        );
                        let resp =
                            build_static_response(query, RCODE_REFUSED, &[], 0, edns_size);
                        log_query(
                            peer_ip,
                            query,
                            rule_raw,
                            "REBIND-BLOCKED",
                            RCODE_REFUSED,
                            false,
                            start,
                        );
                        return resp;
                    }
                }
            }

            match prepare_reply_from_raw(&raw_resp, query, 0, None, max_udp_size, edns_size) {
                Ok(reply) => {
                    let rcode = DnsHeader::parse(&reply).map(|h| h.rcode()).unwrap_or(0);
                    log_query(peer_ip, query, rule_raw, group_name, rcode, false, start);
                    reply
                }
                Err(e) => {
                    log::error!("failed to prepare reply for '{}': {e}", query.norm_qname);
                    build_static_response(query, RCODE_SERVFAIL, &[], 0, edns_size)
                }
            }
        }
        Err(e) => {
            log::warn!(
                "upstream '{}' failed for {} ({}): {e}",
                group_name,
                query.norm_qname,
                qtype_name(query.qtype)
            );
            let resp = build_static_response(query, RCODE_SERVFAIL, &[], 0, edns_size);
            log_query(peer_ip, query, rule_raw, group_name, RCODE_SERVFAIL, false, start);
            resp
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn fetch_and_cache(
    state: &RuntimeState,
    group_name: &str,
    cache_key: &CacheKey,
    norm_qname: &str,
    qtype: u16,
    qclass: u16,
    cd_bit: bool,
    edns_do: bool,
) -> Result<Arc<[u8]>> {
    let group = state
        .upstreams
        .get(group_name)
        .ok_or_else(|| anyhow!("upstream group '{group_name}' not found"))?;

    let up_resp = group
        .query(
            norm_qname,
            qtype,
            qclass,
            cd_bit,
            edns_do,
            state.config.edns_udp_size,
        )
        .await?;

    let meta = inspect_response(&up_resp.raw, None, Some(norm_qname), Some(qtype))?;
    let raw_arc: Arc<[u8]> = Arc::from(up_resp.raw.into_boxed_slice());

    // Cache valid responses (NOERROR and NXDOMAIN); never cache transient errors like SERVFAIL/REFUSED
    let is_cacheable = meta.rcode == RCODE_NOERROR || meta.rcode == RCODE_NXDOMAIN;
    if is_cacheable && !meta.is_truncated {
        let is_negative = meta.rcode == RCODE_NXDOMAIN || meta.answer_count == 0;
        let ttl = if is_negative {
            meta.soa_min_ttl
        } else {
            meta.min_ttl
        };
        state
            .cache
            .insert(cache_key.clone(), Arc::clone(&raw_arc), ttl, is_negative);
    }

    log::debug!(
        "resolved {} ({}) via '{}' ({}) rcode={}",
        norm_qname,
        qtype_name(qtype),
        group_name,
        up_resp.server_label,
        rcode_name(meta.rcode)
    );

    Ok(raw_arc)
}

fn log_query(
    peer_ip: IpAddr,
    query: &ParsedQuery,
    rule: &str,
    action: &str,
    rcode: u8,
    cached: bool,
    start: Instant,
) {
    if !logging::query_log_enabled() {
        return;
    }
    let ms = start.elapsed().as_secs_f64() * 1000.0;
    log::info!(
        "query client={} name={} qtype={} rule=\"{}\" action={} rcode={} cache={} latency={:.2}ms",
        peer_ip,
        query.norm_qname,
        qtype_name(query.qtype),
        rule,
        action,
        rcode_name(rcode),
        if cached { "hit" } else { "miss" },
        ms
    );
}

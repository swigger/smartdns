pub mod bootstrap;
pub mod doh;
pub mod proxy;
pub mod tcp;
pub mod udp;

use self::bootstrap::BootstrapResolver;
use self::doh::DohUpstream;
use self::tcp::TcpOrDotUpstream;
use self::udp::UdpUpstream;
use crate::config::{UpstreamEndpoint, UpstreamStrategy, ValidatedConfig, ValidatedUpstreamGroup};
use crate::dns::types::RCODE_SERVFAIL;
use crate::dns::wire::inspect_response;
use crate::netutil::build_tls_client_config;
use anyhow::{anyhow, Result};
use rustls::ClientConfig;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;

pub struct UpstreamResponse {
    pub raw: Vec<u8>,
    pub server_label: String,
}

enum UpstreamClient {
    Udp(UdpUpstream),
    Tcp(TcpOrDotUpstream),
    Dot(TcpOrDotUpstream),
    Doh(DohUpstream),
}

struct LabeledClient {
    label: String,
    client: UpstreamClient,
}

impl LabeledClient {
    async fn query(
        &self,
        norm_qname: &str,
        qtype: u16,
        qclass: u16,
        cd_bit: bool,
        edns_do: bool,
        edns_udp_size: u16,
    ) -> Result<Vec<u8>> {
        match &self.client {
            UpstreamClient::Udp(u) => {
                u.query(norm_qname, qtype, qclass, cd_bit, edns_do, edns_udp_size)
                    .await
            }
            UpstreamClient::Tcp(t) | UpstreamClient::Dot(t) => {
                t.query(norm_qname, qtype, qclass, cd_bit, edns_do, edns_udp_size)
                    .await
            }
            UpstreamClient::Doh(d) => {
                d.query(norm_qname, qtype, qclass, cd_bit, edns_do, edns_udp_size)
                    .await
            }
        }
    }
}

pub struct UpstreamGroup {
    pub name: String,
    strategy: UpstreamStrategy,
    clients: Vec<Arc<LabeledClient>>,
    rr_cursor: AtomicUsize,
}

impl UpstreamGroup {
    pub fn from_config(
        cfg: &ValidatedUpstreamGroup,
        bootstrap: Arc<BootstrapResolver>,
        dot_tls: Arc<ClientConfig>,
        doh_tls: Arc<ClientConfig>,
    ) -> Self {
        let timeout = Duration::from_millis(cfg.timeout_ms);
        let clients = cfg
            .endpoints
            .iter()
            .map(|ep| {
                let label = ep.display_label();
                let client = match ep {
                    UpstreamEndpoint::Udp {
                        host,
                        port,
                        pinned_ip,
                    } => UpstreamClient::Udp(UdpUpstream::new(
                        host.clone(),
                        *port,
                        *pinned_ip,
                        Arc::clone(&bootstrap),
                        timeout,
                    )),
                    UpstreamEndpoint::Tcp {
                        host,
                        port,
                        pinned_ip,
                    } => UpstreamClient::Tcp(TcpOrDotUpstream::new_tcp(
                        host.clone(),
                        *port,
                        *pinned_ip,
                        cfg.proxy.clone(),
                        Arc::clone(&bootstrap),
                        timeout,
                    )),
                    UpstreamEndpoint::Dot {
                        host,
                        port,
                        pinned_ip,
                    } => UpstreamClient::Dot(TcpOrDotUpstream::new_dot(
                        host.clone(),
                        *port,
                        *pinned_ip,
                        Arc::clone(&dot_tls),
                        cfg.proxy.clone(),
                        Arc::clone(&bootstrap),
                        timeout,
                    )),
                    UpstreamEndpoint::Doh {
                        host,
                        port,
                        path,
                        pinned_ip,
                    } => UpstreamClient::Doh(DohUpstream::new(
                        host.clone(),
                        *port,
                        path.clone(),
                        *pinned_ip,
                        Arc::clone(&doh_tls),
                        cfg.proxy.clone(),
                        Arc::clone(&bootstrap),
                        timeout,
                    )),
                };
                Arc::new(LabeledClient { label, client })
            })
            .collect();

        Self {
            name: cfg.name.clone(),
            strategy: cfg.strategy,
            clients,
            rr_cursor: AtomicUsize::new(0),
        }
    }

    pub async fn query(
        &self,
        norm_qname: &str,
        qtype: u16,
        qclass: u16,
        cd_bit: bool,
        edns_do: bool,
        edns_udp_size: u16,
    ) -> Result<UpstreamResponse> {
        if self.clients.len() == 1 {
            let c = &self.clients[0];
            let raw = c
                .query(norm_qname, qtype, qclass, cd_bit, edns_do, edns_udp_size)
                .await?;
            return Ok(UpstreamResponse {
                raw,
                server_label: c.label.clone(),
            });
        }

        match self.strategy {
            UpstreamStrategy::Fastest => {
                self.query_fastest(norm_qname, qtype, qclass, cd_bit, edns_do, edns_udp_size)
                    .await
            }
            UpstreamStrategy::Fallback => {
                self.query_sequential(
                    0,
                    norm_qname,
                    qtype,
                    qclass,
                    cd_bit,
                    edns_do,
                    edns_udp_size,
                )
                .await
            }
            UpstreamStrategy::RoundRobin => {
                let start = self.rr_cursor.fetch_add(1, Ordering::Relaxed) % self.clients.len();
                self.query_sequential(
                    start,
                    norm_qname,
                    qtype,
                    qclass,
                    cd_bit,
                    edns_do,
                    edns_udp_size,
                )
                .await
            }
        }
    }

    async fn query_fastest(
        &self,
        norm_qname: &str,
        qtype: u16,
        qclass: u16,
        cd_bit: bool,
        edns_do: bool,
        edns_udp_size: u16,
    ) -> Result<UpstreamResponse> {
        let mut set = JoinSet::new();
        for c in &self.clients {
            let client = Arc::clone(c);
            let qname = norm_qname.to_string();
            set.spawn(async move {
                let res = client
                    .query(&qname, qtype, qclass, cd_bit, edns_do, edns_udp_size)
                    .await;
                (client.label.clone(), res)
            });
        }

        let mut servfail_fallback: Option<UpstreamResponse> = None;
        let mut last_err = anyhow!("all upstreams in group '{}' failed", self.name);

        while let Some(joined) = set.join_next().await {
            match joined {
                Ok((label, Ok(raw))) => {
                    let is_servfail = inspect_response(&raw, None, None, None)
                        .map(|m| m.rcode == RCODE_SERVFAIL)
                        .unwrap_or(false);
                    if !is_servfail {
                        set.abort_all();
                        return Ok(UpstreamResponse {
                            raw,
                            server_label: label,
                        });
                    }
                    log::debug!(
                        "upstream '{label}' in group '{}' returned SERVFAIL, waiting for peers",
                        self.name
                    );
                    if servfail_fallback.is_none() {
                        servfail_fallback = Some(UpstreamResponse {
                            raw,
                            server_label: label,
                        });
                    }
                }
                Ok((label, Err(e))) => {
                    log::debug!("upstream '{label}' in group '{}' error: {e}", self.name);
                    last_err = e;
                }
                Err(e) => {
                    last_err = anyhow!("upstream task failed: {e}");
                }
            }
        }

        if let Some(sf) = servfail_fallback {
            return Ok(sf);
        }
        Err(last_err)
    }

    #[allow(clippy::too_many_arguments)]
    async fn query_sequential(
        &self,
        start_idx: usize,
        norm_qname: &str,
        qtype: u16,
        qclass: u16,
        cd_bit: bool,
        edns_do: bool,
        edns_udp_size: u16,
    ) -> Result<UpstreamResponse> {
        let n = self.clients.len();
        let mut servfail_fallback: Option<UpstreamResponse> = None;
        let mut last_err = anyhow!("all upstreams in group '{}' failed", self.name);

        for offset in 0..n {
            let c = &self.clients[(start_idx + offset) % n];
            match c
                .query(norm_qname, qtype, qclass, cd_bit, edns_do, edns_udp_size)
                .await
            {
                Ok(raw) => {
                    let is_servfail = inspect_response(&raw, None, None, None)
                        .map(|m| m.rcode == RCODE_SERVFAIL)
                        .unwrap_or(false);
                    if !is_servfail {
                        return Ok(UpstreamResponse {
                            raw,
                            server_label: c.label.clone(),
                        });
                    }
                    if servfail_fallback.is_none() {
                        servfail_fallback = Some(UpstreamResponse {
                            raw,
                            server_label: c.label.clone(),
                        });
                    }
                }
                Err(e) => {
                    log::debug!("upstream '{}' in group '{}' error: {e}", c.label, self.name);
                    last_err = e;
                }
            }
        }

        if let Some(sf) = servfail_fallback {
            return Ok(sf);
        }
        Err(last_err)
    }
}

pub struct UpstreamManager {
    groups: HashMap<String, Arc<UpstreamGroup>>,
}

impl UpstreamManager {
    pub fn from_config(cfg: &ValidatedConfig) -> Result<Self> {
        let dot_tls = build_tls_client_config(&[b"dot"])?;
        let doh_tls = build_tls_client_config(&[b"h2", b"http/1.1"])?;
        Self::from_config_with_tls(cfg, dot_tls, doh_tls)
    }

    pub fn from_config_with_tls(
        cfg: &ValidatedConfig,
        dot_tls: Arc<ClientConfig>,
        doh_tls: Arc<ClientConfig>,
    ) -> Result<Self> {
        let bootstrap = Arc::new(BootstrapResolver::new(
            cfg.bootstrap_servers.clone(),
            cfg.bootstrap_timeout_ms,
        ));
        let mut groups = HashMap::with_capacity(cfg.upstreams.len());
        for (name, grp_cfg) in &cfg.upstreams {
            let grp = UpstreamGroup::from_config(
                grp_cfg,
                Arc::clone(&bootstrap),
                Arc::clone(&dot_tls),
                Arc::clone(&doh_tls),
            );
            groups.insert(name.clone(), Arc::new(grp));
        }
        Ok(Self { groups })
    }

    pub fn get(&self, name: &str) -> Option<Arc<UpstreamGroup>> {
        self.groups.get(name).cloned()
    }
}

mod cache;
mod config;
mod dns;
mod geo;
mod logging;
mod netutil;
mod rules;
mod server;
mod service;
mod upstream;

#[cfg(test)]
mod e2e_tests;

use crate::config::ValidatedConfig;
use crate::dns::types::{normalize_domain, parse_qtype, qtype_name};
use crate::geo::updater::{update_geosite, UpdateOptions};
use crate::rules::engine::RuleEngine;
use crate::rules::parser::Action;
use crate::server::{load_geosite_if_needed, run_server, RuntimeState};
use crate::service::{DEFAULT_DISPLAY_NAME, DEFAULT_SERVICE_NAME};
use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tokio::sync::watch;

#[derive(Parser)]
#[command(
    name = "smartdns",
    version,
    about = "Lightweight, secure, GeoSite-powered Smart DNS server"
)]
struct Cli {
    /// Path to configuration file (used when running without a subcommand)
    #[arg(short = 'c', long = "config", default_value = "config.toml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run the DNS server
    Run {
        /// Path to configuration file
        #[arg(short = 'c', long = "config", default_value = "config.toml")]
        config: PathBuf,
        /// Internal flag used by Windows SCM when launched as an NT Service
        #[arg(long = "service", hide = true)]
        service: bool,
        /// Windows service name (used with --service)
        #[arg(long = "service-name", default_value = DEFAULT_SERVICE_NAME, hide = true)]
        service_name: String,
    },
    /// Validate configuration, rules, and geosite.dat without starting the server
    Check {
        /// Path to configuration file
        #[arg(short = 'c', long = "config", default_value = "config.toml")]
        config: PathBuf,
    },
    /// Simulate rule matching for a domain and optional query type
    Test {
        /// Path to configuration file
        #[arg(short = 'c', long = "config", default_value = "config.toml")]
        config: PathBuf,
        /// Domain name to test (e.g. www.google.com)
        domain: String,
        /// DNS query type (default: A)
        #[arg(default_value = "A")]
        qtype: String,
    },
    /// Download, verify, and atomically update geosite.dat
    UpdateGeo {
        /// Path to configuration file
        #[arg(short = 'c', long = "config", default_value = "config.toml")]
        config: PathBuf,
        /// Override download URL for geosite.dat
        #[arg(long = "url")]
        url: Option<String>,
        /// Override SHA256 checksum URL
        #[arg(long = "sha256-url")]
        sha256_url: Option<String>,
        /// Override outbound proxy (socks5://... or http://...)
        #[arg(long = "proxy")]
        proxy: Option<String>,
        /// Skip SHA256 checksum verification
        #[arg(long = "no-verify")]
        no_verify: bool,
    },
    /// Manage Windows NT Service lifecycle
    Service {
        #[command(subcommand)]
        action: ServiceActionCmd,
    },
    /// Print version information
    Version,
}

#[derive(Subcommand)]
enum ServiceActionCmd {
    /// Install SmartDNS as a Windows NT Service
    Install {
        #[arg(short = 'c', long = "config", default_value = "config.toml")]
        config: PathBuf,
        #[arg(long = "name", default_value = DEFAULT_SERVICE_NAME)]
        name: String,
        #[arg(long = "display-name", default_value = DEFAULT_DISPLAY_NAME)]
        display_name: String,
    },
    /// Uninstall the Windows NT Service
    Uninstall {
        #[arg(long = "name", default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    /// Start the installed Windows NT Service
    Start {
        #[arg(long = "name", default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    /// Stop the running Windows NT Service
    Stop {
        #[arg(long = "name", default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
    /// Query status of the Windows NT Service
    Status {
        #[arg(long = "name", default_value = DEFAULT_SERVICE_NAME)]
        name: String,
    },
}

fn main() {
    if let Err(e) = run_cli() {
        eprintln!("Error: {e:#}");
        std::process::exit(1);
    }
}

fn run_cli() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        None => cmd_run(&cli.config, false, DEFAULT_SERVICE_NAME),
        Some(Commands::Run {
            config,
            service,
            service_name,
        }) => cmd_run(&config, service, &service_name),
        Some(Commands::Check { config }) => cmd_check(&config),
        Some(Commands::Test {
            config,
            domain,
            qtype,
        }) => cmd_test(&config, &domain, &qtype),
        Some(Commands::UpdateGeo {
            config,
            url,
            sha256_url,
            proxy,
            no_verify,
        }) => cmd_update_geo(&config, url, sha256_url, proxy, !no_verify),
        Some(Commands::Service { action }) => match action {
            ServiceActionCmd::Install {
                config,
                name,
                display_name,
            } => service::install_service(&name, &display_name, &config),
            ServiceActionCmd::Uninstall { name } => service::uninstall_service(&name),
            ServiceActionCmd::Start { name } => service::start_service(&name),
            ServiceActionCmd::Stop { name } => service::stop_service(&name),
            ServiceActionCmd::Status { name } => service::service_status(&name),
        },
        Some(Commands::Version) => {
            println!("smartdns {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
    }
}

fn cmd_run(config_path: &Path, as_service: bool, service_name: &str) -> Result<()> {
    if as_service {
        return service::run_as_service(service_name, config_path);
    }

    let cfg = ValidatedConfig::load_from_path(config_path)?;
    logging::init(cfg.log_settings())?;
    for w in &cfg.warnings {
        log::warn!("config warning: {w}");
    }

    let workers = cfg.workers;
    let abs_cfg_path = cfg.config_path.clone();
    let state = Arc::new(RuntimeState::build(cfg)?);

    let rt = build_tokio_runtime(workers)?;
    rt.block_on(async move {
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        tokio::spawn(async move {
            wait_for_shutdown_signal().await;
            let _ = shutdown_tx.send(true);
        });
        run_server(state, abs_cfg_path, shutdown_rx).await
    })
}

fn cmd_check(config_path: &Path) -> Result<()> {
    let cfg = ValidatedConfig::load_from_path(config_path)?;
    for w in &cfg.warnings {
        eprintln!("WARNING: {w}");
    }
    let db = load_geosite_if_needed(&cfg)?;

    println!("Configuration OK: {}", cfg.config_path.display());
    println!(
        "  Listen     : {} (udp={}, tcp={})",
        cfg.listen_addrs
            .iter()
            .map(|a| a.to_string())
            .collect::<Vec<_>>()
            .join(", "),
        cfg.enable_udp,
        cfg.enable_tcp
    );
    println!("  Upstreams  : {} group(s)", cfg.upstreams.len());
    println!("  Rules      : {} rule(s)", cfg.rules.len());
    if !cfg.block_qtypes.is_empty() {
        println!(
            "  Blocked QT : {}",
            cfg.block_qtypes
                .iter()
                .map(|&q| qtype_name(q).into_owned())
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if !cfg.referenced_geosites.is_empty() {
        println!(
            "  GeoSite DB : {} ({} referenced set(s), {} rules loaded, {} tags in file)",
            cfg.geosite_path.display(),
            db.loaded_set_count(),
            db.loaded_rule_count(),
            db.total_tags_in_file()
        );
    }
    Ok(())
}

fn cmd_test(config_path: &Path, domain: &str, qtype_str: &str) -> Result<()> {
    let cfg = ValidatedConfig::load_from_path(config_path)?;
    let qtype = parse_qtype(qtype_str)?;
    let norm = normalize_domain(domain);

    println!("Query  : {} ({})", norm, qtype_name(qtype));
    if cfg.block_qtypes.contains(&qtype) {
        println!("Match  : [server.block_qtypes]");
        println!("Action : NODATA");
        return Ok(());
    }

    let db = load_geosite_if_needed(&cfg)?;
    let engine = RuleEngine::new(cfg.rules.clone(), db);
    match engine.match_query(&norm, qtype) {
        Some(m) => {
            println!("Match  : rule #{} -> {}", m.rule_index + 1, m.rule_raw);
            match m.action {
                Action::StaticIps(ips) => {
                    let list = ips
                        .iter()
                        .map(|ip| ip.to_string())
                        .collect::<Vec<_>>()
                        .join(", ");
                    println!("Action : STATIC [{list}] (TTL={}s)", cfg.static_ttl);
                }
                Action::NxDomain => println!("Action : NXDOMAIN"),
                Action::NoData => println!("Action : NODATA"),
                Action::Refused => println!("Action : REFUSED"),
                Action::Upstream(name) => {
                    println!("Action : UPSTREAM {name}");
                    if let Some(grp) = cfg.upstreams.get(name) {
                        println!("  Strategy : {:?}", grp.strategy);
                        for ep in &grp.endpoints {
                            println!("  Server   : {}", ep.display_label());
                        }
                    }
                }
            }
        }
        None => {
            println!("Match  : <none>");
            println!("Action : REFUSED");
        }
    }
    Ok(())
}

fn cmd_update_geo(
    config_path: &Path,
    url: Option<String>,
    sha256_url: Option<String>,
    proxy: Option<String>,
    verify_sha256: bool,
) -> Result<()> {
    let cfg = ValidatedConfig::load_from_path(config_path)?;
    logging::init(logging::LogSettings {
        level: log::LevelFilter::Info,
        query_log: false,
        file: None,
        max_size_bytes: 0,
        max_backups: 0,
    })?;

    let rt = build_tokio_runtime(1)?;
    let summary = rt.block_on(update_geosite(
        &cfg,
        UpdateOptions {
            url_override: url,
            sha256_url_override: sha256_url,
            proxy_override: proxy,
            verify_sha256,
        },
    ))?;

    println!("Updated geosite database: {}", summary.target_path.display());
    println!("  Size            : {} bytes", summary.bytes_written);
    println!(
        "  SHA256          : {} ({})",
        summary.sha256_hex,
        if summary.sha256_verified {
            "verified"
        } else {
            "unverified"
        }
    );
    println!("  Total tags      : {}", summary.total_tags);
    println!(
        "  Referenced tags : {} verified present",
        summary.verified_referenced_tags
    );
    #[cfg(unix)]
    println!("Tip: send SIGHUP to the running smartdns process to hot-reload the new database.");
    #[cfg(windows)]
    println!("Tip: restart the SmartDNS service (`smartdns service stop && smartdns service start`) to load the new database.");
    Ok(())
}

pub(crate) fn build_tokio_runtime(workers: usize) -> Result<tokio::runtime::Runtime> {
    let mut builder = tokio::runtime::Builder::new_multi_thread();
    if workers > 0 {
        builder.worker_threads(workers);
    }
    builder.enable_all();
    Ok(builder.build()?)
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

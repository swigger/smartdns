use crate::config::ValidatedConfig;
use crate::logging;
use crate::server::{run_server, RuntimeState};
use anyhow::{anyhow, Context, Result};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::watch;
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_dispatcher;
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

struct ServiceRunArgs {
    service_name: String,
    config_path: PathBuf,
}

static SERVICE_ARGS: OnceLock<ServiceRunArgs> = OnceLock::new();

windows_service::define_windows_service!(ffi_service_main, service_main);

pub fn install_service(name: &str, display_name: &str, config_path: &Path) -> Result<()> {
    let abs_cfg = canonical_or_abs(config_path)?;
    // Fail-Fast: validate config before registering the Windows service
    let cfg = ValidatedConfig::load_from_path(&abs_cfg)?;
    if cfg.log_file.is_none() {
        eprintln!(
            "Warning: [log].file is empty in '{}'. Setting a log file path is strongly recommended for Windows NT Service mode.",
            abs_cfg.display()
        );
    }

    let exe_path = std::env::current_exe().context("failed to determine current executable path")?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .context("failed to open Windows Service Control Manager (run as Administrator)")?;

    let info = ServiceInfo {
        name: OsString::from(name),
        display_name: OsString::from(display_name),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe_path.clone(),
        launch_arguments: vec![
            OsString::from("run"),
            OsString::from("--service"),
            OsString::from("--service-name"),
            OsString::from(name),
            OsString::from("-c"),
            abs_cfg.clone().into_os_string(),
        ],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };

    let service = manager
        .create_service(
            &info,
            ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::QUERY_STATUS,
        )
        .with_context(|| format!("failed to install Windows service '{name}'"))?;

    let _ = service.set_description("Lightweight, secure GeoSite-powered Smart DNS server");

    // Auto-restart after 5s on unexpected crash
    let failure_actions = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(5),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(15),
            },
            ServiceAction {
                action_type: ServiceActionType::None,
                delay: Duration::ZERO,
            },
        ]),
    };
    let _ = service.update_failure_actions(failure_actions);

    println!("Installed Windows service '{name}' ({display_name})");
    println!("  Executable : {}", exe_path.display());
    println!("  Config     : {}", abs_cfg.display());
    println!("  Start with : smartdns service start --name {name}");
    Ok(())
}

pub fn uninstall_service(name: &str) -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("failed to open Windows Service Control Manager (run as Administrator)")?;
    let service = manager
        .open_service(
            name,
            ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE,
        )
        .with_context(|| format!("failed to open Windows service '{name}'"))?;

    if let Ok(status) = service.query_status() {
        if status.current_state != ServiceState::Stopped {
            let _ = service.stop();
            for _ in 0..20 {
                std::thread::sleep(Duration::from_millis(250));
                if let Ok(st) = service.query_status() {
                    if st.current_state == ServiceState::Stopped {
                        break;
                    }
                }
            }
        }
    }

    service
        .delete()
        .with_context(|| format!("failed to delete Windows service '{name}'"))?;
    println!("Uninstalled Windows service '{name}'");
    Ok(())
}

pub fn start_service(name: &str) -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("failed to open Windows Service Control Manager (run as Administrator)")?;
    let service = manager
        .open_service(name, ServiceAccess::START | ServiceAccess::QUERY_STATUS)
        .with_context(|| format!("failed to open Windows service '{name}'"))?;
    service
        .start(&[] as &[&std::ffi::OsStr])
        .with_context(|| format!("failed to start Windows service '{name}'"))?;
    println!("Started Windows service '{name}'");
    Ok(())
}

pub fn stop_service(name: &str) -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("failed to open Windows Service Control Manager (run as Administrator)")?;
    let service = manager
        .open_service(name, ServiceAccess::STOP | ServiceAccess::QUERY_STATUS)
        .with_context(|| format!("failed to open Windows service '{name}'"))?;
    service
        .stop()
        .with_context(|| format!("failed to stop Windows service '{name}'"))?;
    println!("Stopped Windows service '{name}'");
    Ok(())
}

pub fn service_status(name: &str) -> Result<()> {
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .context("failed to open Windows Service Control Manager")?;
    let service = manager
        .open_service(name, ServiceAccess::QUERY_STATUS)
        .with_context(|| format!("failed to open Windows service '{name}'"))?;
    let status = service.query_status()?;
    println!("Service '{name}': {:?}", status.current_state);
    Ok(())
}

pub fn run_as_service(name: &str, config_path: &Path) -> Result<()> {
    let abs_cfg = canonical_or_abs(config_path)?;
    let _ = SERVICE_ARGS.set(ServiceRunArgs {
        service_name: name.to_string(),
        config_path: abs_cfg,
    });
    service_dispatcher::start(name, ffi_service_main)
        .map_err(|e| anyhow!("Windows SCM service dispatcher failed: {e}"))?;
    Ok(())
}

fn service_main(_arguments: Vec<OsString>) {
    if let Err(e) = run_service_inner() {
        log::error!("Windows service exited with error: {e:#}");
    }
}

fn run_service_inner() -> Result<()> {
    let args = SERVICE_ARGS
        .get()
        .ok_or_else(|| anyhow!("missing service startup arguments"))?;

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let tx_handler = shutdown_tx.clone();

    let status_handle =
        service_control_handler::register(&args.service_name, move |control_event| {
            match control_event {
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    let _ = tx_handler.send(true);
                    ServiceControlHandlerResult::NoError
                }
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                _ => ServiceControlHandlerResult::NotImplemented,
            }
        })?;

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StartPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::from_secs(10),
        process_id: None,
    })?;

    let init_res = (|| -> Result<(ValidatedConfig, Arc<RuntimeState>)> {
        let cfg = ValidatedConfig::load_from_path(&args.config_path)?;
        logging::init(cfg.log_settings())?;
        for w in &cfg.warnings {
            log::warn!("config warning: {w}");
        }
        let state = Arc::new(RuntimeState::build(cfg.clone())?);
        Ok((cfg, state))
    })();

    let (cfg, state) = match init_res {
        Ok(pair) => pair,
        Err(e) => {
            log::error!("service startup failed: {e:#}");
            let _ = status_handle.set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: ServiceState::Stopped,
                controls_accepted: ServiceControlAccept::empty(),
                exit_code: ServiceExitCode::ServiceSpecific(1),
                checkpoint: 0,
                wait_hint: Duration::ZERO,
                process_id: None,
            });
            return Err(e);
        }
    };

    status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Running,
        controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    })?;

    let rt = crate::build_tokio_runtime(cfg.workers)?;
    let run_res = rt.block_on(run_server(state, args.config_path.clone(), shutdown_rx));

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::StopPending,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 1,
        wait_hint: Duration::from_secs(5),
        process_id: None,
    });

    let exit_code = if run_res.is_ok() {
        ServiceExitCode::Win32(0)
    } else {
        ServiceExitCode::ServiceSpecific(2)
    };

    let _ = status_handle.set_service_status(ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: ServiceState::Stopped,
        controls_accepted: ServiceControlAccept::empty(),
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::ZERO,
        process_id: None,
    });

    run_res
}

fn canonical_or_abs(path: &Path) -> Result<PathBuf> {
    if let Ok(canon) = std::fs::canonicalize(path) {
        // Strip Windows verbatim `\\?\` prefix if present so launch args stay clean
        let s = canon.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return Ok(PathBuf::from(stripped));
        }
        return Ok(canon);
    }
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()?.join(path))
    }
}

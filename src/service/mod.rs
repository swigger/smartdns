#[cfg(windows)]
mod windows;

#[cfg(not(windows))]
use anyhow::Result;
#[cfg(not(windows))]
use std::path::Path;

pub const DEFAULT_SERVICE_NAME: &str = "SmartDNS";
pub const DEFAULT_DISPLAY_NAME: &str = "SmartDNS Service";

#[cfg(windows)]
pub use windows::{
    install_service, run_as_service, service_status, start_service, stop_service, uninstall_service,
};

#[cfg(not(windows))]
pub fn install_service(_name: &str, _display_name: &str, _config_path: &Path) -> Result<()> {
    anyhow::bail!(
        "`smartdns service` is for Windows NT Services. On Linux/OpenWrt/macOS, please use the templates in deploy/ (systemd, openwrt procd, or macos launchd)."
    )
}

#[cfg(not(windows))]
pub fn uninstall_service(_name: &str) -> Result<()> {
    anyhow::bail!("`smartdns service` is only supported on Windows.")
}

#[cfg(not(windows))]
pub fn start_service(_name: &str) -> Result<()> {
    anyhow::bail!("`smartdns service` is only supported on Windows.")
}

#[cfg(not(windows))]
pub fn stop_service(_name: &str) -> Result<()> {
    anyhow::bail!("`smartdns service` is only supported on Windows.")
}

#[cfg(not(windows))]
pub fn service_status(_name: &str) -> Result<()> {
    anyhow::bail!("`smartdns service` is only supported on Windows.")
}

#[cfg(not(windows))]
pub fn run_as_service(_name: &str, _config_path: &Path) -> Result<()> {
    anyhow::bail!("`--service` (Windows SCM mode) is only supported on Windows.")
}

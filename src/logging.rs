use anyhow::{anyhow, Result};
use log::{Level, LevelFilter, Log, Metadata, Record};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

pub struct LogSettings {
    pub level: LevelFilter,
    pub query_log: bool,
    pub file: Option<PathBuf>,
    pub max_size_bytes: u64,
    pub max_backups: usize,
}

enum LogSink {
    Stderr,
    File(RotatingFile),
}

struct RotatingFile {
    path: PathBuf,
    file: File,
    current_size: u64,
    max_size_bytes: u64,
    max_backups: usize,
}

impl RotatingFile {
    fn open(path: PathBuf, max_size_bytes: u64, max_backups: usize) -> io::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent)?;
            }
        }
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let current_size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Self {
            path,
            file,
            current_size,
            max_size_bytes: max_size_bytes.max(64 * 1024),
            max_backups,
        })
    }

    fn write_line(&mut self, line: &[u8]) -> io::Result<()> {
        if self.current_size + (line.len() as u64) > self.max_size_bytes {
            self.rotate()?;
        }
        self.file.write_all(line)?;
        self.current_size += line.len() as u64;
        Ok(())
    }

    fn rotate(&mut self) -> io::Result<()> {
        let _ = self.file.flush();
        if self.max_backups == 0 {
            let file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&self.path)?;
            self.file = file;
            self.current_size = 0;
            return Ok(());
        }

        // Shift backups: .N-1 -> .N ... .1 -> .2
        for idx in (1..self.max_backups).rev() {
            let from = backup_path(&self.path, idx);
            let to = backup_path(&self.path, idx + 1);
            if from.exists() {
                let _ = fs::remove_file(&to);
                let _ = fs::rename(&from, &to);
            }
        }

        // Close current file by replacing handle with temporary open after rename
        let first_backup = backup_path(&self.path, 1);
        let _ = fs::remove_file(&first_backup);

        // On Windows we cannot rename an open file; truncate-copy fallback ensures rotation works everywhere.
        #[cfg(windows)]
        {
            let _ = fs::copy(&self.path, &first_backup);
            let file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&self.path)?;
            self.file = file;
            self.current_size = 0;
            return Ok(());
        }

        #[cfg(not(windows))]
        {
            let _ = fs::rename(&self.path, &first_backup);
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            self.file = file;
            self.current_size = 0;
            Ok(())
        }
    }
}

fn backup_path(base: &Path, idx: usize) -> PathBuf {
    let mut name = base.as_os_str().to_os_string();
    name.push(format!(".{idx}"));
    PathBuf::from(name)
}

struct SmartLogger {
    sink: Mutex<LogSink>,
    query_log: AtomicBool,
}

static LOGGER: OnceLock<SmartLogger> = OnceLock::new();

impl Log for SmartLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let ts = format_utc_now();
        let line = format!(
            "{} {:<5} [{}] {}\n",
            ts,
            level_short(record.level()),
            record.target(),
            record.args()
        );
        if let Ok(mut sink) = self.sink.lock() {
            match &mut *sink {
                LogSink::Stderr => {
                    let _ = io::stderr().write_all(line.as_bytes());
                }
                LogSink::File(rf) => {
                    let _ = rf.write_line(line.as_bytes());
                }
            }
        }
    }

    fn flush(&self) {
        if let Ok(mut sink) = self.sink.lock() {
            match &mut *sink {
                LogSink::Stderr => {
                    let _ = io::stderr().flush();
                }
                LogSink::File(rf) => {
                    let _ = rf.file.flush();
                }
            }
        }
    }
}

fn level_short(level: Level) -> &'static str {
    match level {
        Level::Error => "ERROR",
        Level::Warn => "WARN",
        Level::Info => "INFO",
        Level::Debug => "DEBUG",
        Level::Trace => "TRACE",
    }
}

pub fn parse_level_filter(s: &str) -> Result<LevelFilter> {
    match s.trim().to_ascii_lowercase().as_str() {
        "off" => Ok(LevelFilter::Off),
        "error" => Ok(LevelFilter::Error),
        "warn" | "warning" => Ok(LevelFilter::Warn),
        "info" => Ok(LevelFilter::Info),
        "debug" => Ok(LevelFilter::Debug),
        "trace" => Ok(LevelFilter::Trace),
        other => Err(anyhow!("invalid log level '{other}'")),
    }
}

pub fn init(settings: LogSettings) -> Result<()> {
    let sink = match settings.file {
        Some(path) => LogSink::File(RotatingFile::open(
            path,
            settings.max_size_bytes,
            settings.max_backups,
        )?),
        None => LogSink::Stderr,
    };

    if let Some(existing) = LOGGER.get() {
        if let Ok(mut guard) = existing.sink.lock() {
            *guard = sink;
        }
        existing
            .query_log
            .store(settings.query_log, Ordering::Relaxed);
        log::set_max_level(settings.level);
        return Ok(());
    }

    let logger = LOGGER.get_or_init(|| SmartLogger {
        sink: Mutex::new(sink),
        query_log: AtomicBool::new(settings.query_log),
    });
    let _ = log::set_logger(logger);
    log::set_max_level(settings.level);
    Ok(())
}

pub fn query_log_enabled() -> bool {
    LOGGER
        .get()
        .map(|l| l.query_log.load(Ordering::Relaxed))
        .unwrap_or(false)
}

/// Format current UTC timestamp as `YYYY-MM-DDTHH:MM:SS.mmmZ` without pulling in chrono/time.
fn format_utc_now() -> String {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let total_secs = dur.as_secs() as i64;
    let millis = dur.subsec_millis();

    let days = total_secs.div_euclid(86_400);
    let secs_of_day = total_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;

    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{millis:03}Z")
}

/// Howard Hinnant's civil-from-days algorithm (days since 1970-01-01).
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_civil_from_days_epoch() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19723), (2024, 1, 1));
        assert_eq!(civil_from_days(19782), (2024, 2, 29));
    }
}

//! CLI and configuration resolution. Never include credentials in Debug output.
use anyhow::{anyhow, bail, Result};
use clap::{Parser, ValueEnum};
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "dreamhost-ddns",
    version,
    about = "Updates DreamHost DNS A and AAAA records with the current WAN IP"
)]
pub struct Args {
    #[arg(short, long)]
    pub verbose: bool,
    #[arg(long, value_enum)]
    pub log_level: Option<LogLevel>,
    #[arg(short, long)]
    config: Option<PathBuf>,
    #[arg(long)]
    api_key: Option<String>,
    #[arg(long)]
    record: Option<String>,
    /// Explicit DNS zone (optional; otherwise discover it).
    #[arg(long)]
    zone: Option<String>,
    /// Persistent directory for unresolved mutation safeguards.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    #[arg(long)]
    pub dry_run: bool,
    /// Poll authoritative DNS publication after API confirmation (also on unchanged live runs).
    #[arg(long)]
    pub verify_dns: bool,
    #[arg(long, conflicts_with = "ipv6_only")]
    pub ipv4_only: bool,
    #[arg(long, conflicts_with = "ipv4_only")]
    pub ipv6_only: bool,
}
#[derive(Clone, Copy, ValueEnum)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}
impl From<LogLevel> for log::LevelFilter {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Error => Self::Error,
            LogLevel::Warn => Self::Warn,
            LogLevel::Info => Self::Info,
            LogLevel::Debug => Self::Debug,
            LogLevel::Trace => Self::Trace,
        }
    }
}
#[derive(Default, Deserialize)]
struct Values {
    dreamhost_api_key: Option<String>,
    dns_record: Option<String>,
    dns_zone: Option<String>,
    state_dir: Option<PathBuf>,
}
impl Values {
    fn fill(&mut self, fallback: Self) {
        if self.dreamhost_api_key.is_none() {
            self.dreamhost_api_key = fallback.dreamhost_api_key;
        }
        if self.dns_record.is_none() {
            self.dns_record = fallback.dns_record;
        }
        if self.dns_zone.is_none() {
            self.dns_zone = fallback.dns_zone;
        }
        if self.state_dir.is_none() {
            self.state_dir = fallback.state_dir;
        }
    }
}
pub struct Config {
    pub api_key: String,
    pub record: String,
    pub zone: Option<String>,
    pub state_dir: Option<PathBuf>,
}
fn load(path: &Path) -> Result<Values> {
    let text =
        std::fs::read_to_string(path).map_err(|_| anyhow!("Unable to read configuration file"))?;
    // TOML parsing errors can quote the source line, including a credential.
    toml::from_str(&text).map_err(|_| {
        anyhow!("Invalid TOML configuration (details withheld to protect credentials)")
    })
}
fn finish(values: Values) -> Result<Config> {
    let api_key = values
        .dreamhost_api_key
        .ok_or_else(|| anyhow!("Missing DreamHost API key"))?;
    if api_key.is_empty() || api_key.chars().any(char::is_whitespace) {
        bail!("Missing or invalid DreamHost API key");
    }
    let record = values
        .dns_record
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow!("Missing DNS record"))?;
    if values
        .state_dir
        .as_ref()
        .is_some_and(|p| p.as_os_str().is_empty())
    {
        bail!("Empty state directory");
    }
    Ok(Config {
        api_key,
        record,
        zone: values.dns_zone,
        state_dir: values.state_dir,
    })
}
impl Args {
    pub fn level(&self) -> log::LevelFilter {
        self.log_level.map(Into::into).unwrap_or(
            if self.verbose || self.dry_run || self.verify_dns {
                log::LevelFilter::Info
            } else {
                log::LevelFilter::Warn
            },
        )
    }
    pub fn resolve(&self) -> Result<Config> {
        let mut values = Values {
            dreamhost_api_key: self.api_key.clone(),
            dns_record: self.record.clone(),
            dns_zone: self.zone.clone(),
            state_dir: self.state_dir.clone(),
        };
        values.fill(Values {
            dreamhost_api_key: std::env::var("DREAMHOST_API_KEY").ok(),
            dns_record: std::env::var("DNS_RECORD").ok(),
            dns_zone: std::env::var("DNS_ZONE").ok(),
            state_dir: std::env::var_os("DREAMHOST_DDNS_STATE_DIR").map(PathBuf::from),
        });
        if let Some(path) = &self.config {
            values.fill(load(path)?);
        }
        let default = Path::new("config.toml");
        if self.config.as_deref() != Some(default) && default.try_exists()? {
            values.fill(load(default)?);
        }
        finish(values)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn precedence_preserves_explicit_values() {
        let mut values = Values {
            dreamhost_api_key: Some("cli".into()),
            ..Values::default()
        };
        values.fill(Values {
            dreamhost_api_key: Some("env".into()),
            dns_record: Some("home.example.com".into()),
            ..Values::default()
        });
        values.fill(Values {
            dns_record: Some("other.example.com".into()),
            dns_zone: Some("example.com".into()),
            ..Values::default()
        });
        let c = finish(values).unwrap();
        assert_eq!(c.api_key, "cli");
        assert_eq!(c.record, "home.example.com");
        assert_eq!(c.zone.as_deref(), Some("example.com"));
    }
    #[test]
    fn invalid_credentials_are_not_echoed() {
        let error = finish(Values {
            dreamhost_api_key: Some("secret token".into()),
            dns_record: Some("home.example.com".into()),
            ..Values::default()
        })
        .err()
        .unwrap();
        assert!(!format!("{error:#}").contains("secret"));
    }
    #[test]
    fn cli_preserves_flags_and_rejects_conflicting_families() {
        let args = Args::try_parse_from([
            "ddns",
            "--record",
            "home.example.com",
            "--api-key",
            "fake",
            "--zone",
            "example.com",
            "--dry-run",
            "--ipv4-only",
        ])
        .unwrap();
        assert!(args.dry_run && args.ipv4_only && !args.ipv6_only);
        assert!(Args::try_parse_from(["ddns", "--ipv4-only", "--ipv6-only"]).is_err());
    }
    #[test]
    fn authoritative_verification_is_opt_in() {
        assert!(!Args::try_parse_from(["ddns"]).unwrap().verify_dns);
        assert!(
            Args::try_parse_from(["ddns", "--verify-dns"])
                .unwrap()
                .verify_dns
        );
    }
    #[test]
    fn missing_required_config_is_an_error() {
        assert!(finish(Values::default()).is_err());
    }
}

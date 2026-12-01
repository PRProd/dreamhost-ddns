//! DreamHost DDNS executable using the v1 API and verified update engine.
mod config;
mod ip_detection;
mod pending;

use anyhow::{anyhow, bail, Result};
use clap::Parser;
use config::Args;
use dreamhost_ddns::ddns::{reconcile_api_with_guard, Outcome, Target};
use dreamhost_ddns::dns_verify::Authority;
use dreamhost_ddns::dreamhost::{DreamhostClient, RecordType};
use log::{error, info, warn};
use reqwest::blocking::Client;
use std::net::IpAddr;
use std::path::Path;
use std::time::Duration;

fn selected_families(args: &Args) -> Vec<RecordType> {
    let mut result = Vec::new();
    if !args.ipv6_only {
        result.push(RecordType::A);
    }
    if !args.ipv4_only {
        result.push(RecordType::Aaaa);
    }
    result
}
fn label(family: RecordType) -> &'static str {
    match family {
        RecordType::A => "A",
        RecordType::Aaaa => "AAAA",
    }
}
fn report_outcome(
    family: RecordType,
    ip: IpAddr,
    outcome: Outcome,
    dry_run: bool,
    verify_dns: bool,
) -> Result<()> {
    let family = label(family);
    match outcome {
        Outcome::Unchanged { zone } if dry_run => info!("DRY RUN: {family} API record already matches {ip} (zone={zone}); delegation checked={verify_dns}"),
        Outcome::Unchanged { zone } if verify_dns => info!("{family} already up-to-date and authoritatively verified: {ip} (zone={zone})"),
        Outcome::Unchanged { zone } => info!("{family} already up-to-date in DreamHost API: {ip} (zone={zone}); authoritative publication not checked"),
        Outcome::WouldCreate { zone } => info!("DRY RUN: Would create {family} record -> {ip} (zone={zone})"),
        Outcome::WouldUpdate { zone, old_ip } => info!("DRY RUN: Would update {family} record {old_ip} -> {ip} (zone={zone})"),
        Outcome::ApiConfirmed { zone, task_id } if verify_dns => info!("{family} DNS update verified: {ip} (zone={zone}, task={task_id})"),
        Outcome::ApiConfirmed { zone, task_id } => info!("{family} DNS update confirmed by API: {ip} (zone={zone}, task={task_id}); authoritative publication not checked"),
        Outcome::PreservedNoIp => bail!("Unexpected missing IP outcome"),
    }
    Ok(())
}
// Keep the API mutation lifecycle separate from optional public DNS polling.
fn finish_api_stage(
    marker: &mut pending::Pending,
    outcome: (Outcome, Option<Authority>),
) -> Result<(Outcome, Option<Authority>)> {
    marker.complete()?;
    if matches!(&outcome.0, Outcome::ApiConfirmed { .. }) {
        info!("API_MUTATION=PASS (task and fresh readback confirmed)");
    }
    Ok(outcome)
}
fn reconcile_family(
    api: &DreamhostClient,
    target: &Target,
    family: RecordType,
    ip: IpAddr,
    state_dir: Option<&Path>,
    args: &Args,
) -> Result<()> {
    let (outcome, authority) = if args.dry_run {
        reconcile_api_with_guard(api, target, family, Some(ip), true, args.verify_dns, || {
            bail!("Dry run attempted a mutation")
        })?
    } else {
        let mut marker = pending::Pending::new(
            state_dir.ok_or_else(|| anyhow!("Missing persistent state directory"))?,
            target,
            family,
        );
        marker.ensure_clear()?;
        let confirmed = reconcile_api_with_guard(
            api,
            target,
            family,
            Some(ip),
            false,
            args.verify_dns,
            || marker.begin(ip),
        )?;
        // API task and fresh readback succeeded. Public DNS delay is not an uncertain mutation.
        finish_api_stage(&mut marker, confirmed)?
    };
    if !args.dry_run {
        if args.verify_dns {
            if matches!(
                &outcome,
                Outcome::Unchanged { .. } | Outcome::ApiConfirmed { .. }
            ) {
                authority.ok_or_else(|| anyhow!("Missing verified authority"))?.verify(target.fqdn(), ip).map_err(|e| anyhow!("API state confirmed; optional authoritative publication unconfirmed: {e:#}"))?;
            }
        } else {
            info!("DNS_PUBLICATION=SKIPPED (enable --verify-dns to check)");
        }
    }
    report_outcome(family, ip, outcome, args.dry_run, args.verify_dns)
}
fn run(args: &Args) -> Result<()> {
    let config = args.resolve()?;
    let target = Target::new(&config.record, config.zone.as_deref())?;
    let state_dir = if args.dry_run {
        None
    } else {
        Some(match config.state_dir {
            Some(dir) => dir,
            None => pending::default_dir()?,
        })
    };
    let api = DreamhostClient::new(&config.api_key)?;
    let identity = api.identity()?;
    if !identity.api_key.permissions.iter().any(|p| p == "dns:read") {
        bail!("API key lacks dns:read permission");
    }
    if !args.dry_run && !identity.has_dns_permissions() {
        bail!("API key lacks dns:write permission");
    }
    info!(
        "API_AUTHENTICATION=PASS DNS_READ_ACCESS=PASS DNS_WRITE_PERMISSION={}",
        if identity.has_dns_permissions() {
            "YES"
        } else {
            "NO"
        }
    );
    info!("Record: {}", target.fqdn());
    let client = Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .user_agent(concat!("dreamhost-ddns/", env!("CARGO_PKG_VERSION")))
        .build()?;
    let mut failed = false;
    let mut detected = false;
    for family in selected_families(args) {
        let Some(ip) = ip_detection::detect(&client, family) else {
            warn!(
                "No valid {} WAN address detected; existing records preserved",
                label(family)
            );
            if family == RecordType::A || args.ipv6_only {
                failed = true;
            }
            continue;
        };
        detected = true;
        info!("Detected {} WAN: {ip}", label(family));
        if let Err(e) = reconcile_family(&api, &target, family, ip, state_dir.as_deref(), args) {
            error!("{} reconciliation failed: {e:#}", label(family));
            failed = true;
        }
    }
    if !detected || failed {
        bail!("One or more requested DDNS operations were not confirmed");
    }
    if args.dry_run {
        info!("DRY_RUN=PASS (no DNS mutations)");
    } else {
        info!("DDNS_STATUS=PASS");
    }
    Ok(())
}
fn main() {
    let args = Args::parse();
    // Do not enable dependency trace logs or read RUST_LOG: HTTP internals may contain sensitive data.
    env_logger::Builder::new()
        .filter_level(log::LevelFilter::Off)
        .filter_module("dreamhost_ddns", args.level())
        .init();
    if let Err(e) = run(&args) {
        // API client and configuration parser sanitize errors before reaching this boundary.
        eprintln!("ERROR: {e:#}");
        std::process::exit(1);
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn api_confirmation_clears_marker_before_optional_dns_check() {
        let dir =
            std::env::temp_dir().join(format!("ddns-api-stage-{:032x}", rand::random::<u128>()));
        let target = Target::new("home.example.com", Some("example.com")).unwrap();
        let ip = "8.8.8.8".parse().unwrap();
        let mut marker = pending::Pending::new(&dir, &target, RecordType::A);
        marker.begin(ip).unwrap();
        let result = finish_api_stage(
            &mut marker,
            (
                Outcome::ApiConfirmed {
                    zone: "example.com".into(),
                    task_id: "123".into(),
                },
                None,
            ),
        )
        .unwrap();
        assert!(matches!(result.0, Outcome::ApiConfirmed { .. }));
        // The optional verifier may fail independently; the marker must already be clear.
        assert!(result.1.is_none());
        pending::Pending::new(&dir, &target, RecordType::A)
            .ensure_clear()
            .unwrap();
        std::fs::remove_dir_all(dir).unwrap();
    }
    #[test]
    fn default_is_dual_stack() {
        assert_eq!(
            selected_families(&Args::try_parse_from(["ddns"]).unwrap()),
            vec![RecordType::A, RecordType::Aaaa]
        );
    }
    #[test]
    fn explicit_family_is_respected() {
        for (flag, family) in [
            ("--ipv4-only", RecordType::A),
            ("--ipv6-only", RecordType::Aaaa),
        ] {
            assert_eq!(
                selected_families(&Args::try_parse_from(["ddns", flag]).unwrap()),
                vec![family]
            );
        }
    }
}

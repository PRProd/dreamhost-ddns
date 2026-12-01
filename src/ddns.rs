//! DDNS decision engine. API confirmation is not DNS publication confirmation.
//! Executable callers use a durable mutation guard and an optional publication check.
use crate::dns_verify::Authority;
use crate::dreamhost::{ApiError, DnsRecord, DreamhostClient, RecordType, Task};
use anyhow::{anyhow, bail, Context, Result};
use std::net::IpAddr;

/// Normalize an ASCII DNS hostname (international names must use Punycode).
fn hostname(input: &str) -> Result<String> {
    let name = input
        .strip_suffix('.')
        .unwrap_or(input)
        .to_ascii_lowercase();
    if name.len() > 253
        || !name.contains('.')
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        bail!("Invalid DNS hostname; supply a fully qualified ASCII or Punycode name");
    }
    Ok(name)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    fqdn: String,
    explicit_zone: Option<String>,
}

impl Target {
    pub fn new(record: &str, zone: Option<&str>) -> Result<Self> {
        let fqdn = hostname(record)?;
        let explicit_zone = zone.map(hostname).transpose()?;
        if let Some(zone) = &explicit_zone {
            relative_name(&fqdn, zone)?;
        }
        Ok(Self {
            fqdn,
            explicit_zone,
        })
    }

    pub fn fqdn(&self) -> &str {
        &self.fqdn
    }
}

fn relative_name(fqdn: &str, zone: &str) -> Result<String> {
    if fqdn == zone {
        return Ok("@".into());
    }
    fqdn.strip_suffix(zone)
        .and_then(|prefix| prefix.strip_suffix('.'))
        .filter(|prefix| !prefix.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| anyhow!("DNS record is not within the selected zone"))
}

fn family_name(family: RecordType) -> &'static str {
    match family {
        RecordType::A => "A",
        RecordType::Aaaa => "AAAA",
    }
}

// Conservative sanity checks, not a proof that an address is globally reachable.
pub fn validate_wan(ip: IpAddr, family: RecordType) -> Result<()> {
    if RecordType::for_ip(ip) != family {
        bail!("WAN IP family mismatch");
    }
    let invalid = match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_multicast()
                || v.is_broadcast()
                || v.is_documentation()
                || a == 0
                || a >= 240
                || (a == 100 && (64..=127).contains(&b))
                || (a == 198 && (b == 18 || b == 19))
                || (a == 192 && b == 0 && c == 0)
        }
        IpAddr::V6(v) => {
            let s = v.segments();
            // Global unicast range; reject documentation space as well.
            s[0] & 0xe000 != 0x2000 || (s[0] == 0x2001 && s[1] == 0x0db8) || s[0] & 0xfff0 == 0x3ff0
        }
    };
    if invalid {
        bail!("Refusing non-public or special-use WAN IP address");
    }
    Ok(())
}

trait Backend {
    fn list(&self, zone: &str) -> Result<Vec<DnsRecord>>;
    fn create(&self, zone: &str, name: &str, ip: IpAddr) -> Result<Task>;
    fn update(&self, zone: &str, old: &DnsRecord, ip: IpAddr) -> Result<Task>;
    fn wait(&self, task: Task) -> Result<Task>;
}

impl Backend for DreamhostClient {
    fn list(&self, zone: &str) -> Result<Vec<DnsRecord>> {
        self.list_records(zone)
    }
    fn create(&self, zone: &str, name: &str, ip: IpAddr) -> Result<Task> {
        self.create_ip(zone, name, ip)
    }
    fn update(&self, zone: &str, old: &DnsRecord, ip: IpAddr) -> Result<Task> {
        self.update_ip(zone, old, ip)
    }
    fn wait(&self, task: Task) -> Result<Task> {
        self.wait_for_task(task)
    }
}

struct Snapshot {
    zone: String,
    name: String,
    records: Vec<DnsRecord>,
}

fn resolve_zone(api: &impl Backend, target: &Target) -> Result<Snapshot> {
    if let Some(zone) = &target.explicit_zone {
        return Ok(Snapshot {
            zone: zone.clone(),
            name: relative_name(&target.fqdn, zone)?,
            records: api.list(zone)?,
        });
    }
    // Discover the closest accessible API zone; DNS delegation is a separate check.
    // Never treat permission failures, unknown 404s or transport errors as absence.
    let mut candidate = target.fqdn.as_str();
    loop {
        match api.list(candidate) {
            Ok(records) => {
                return Ok(Snapshot {
                    zone: candidate.to_owned(),
                    name: relative_name(&target.fqdn, candidate)?,
                    records,
                })
            }
            Err(e)
                if e.downcast_ref::<ApiError>()
                    .is_some_and(|a| a.status == 404 && a.code == "domain_not_found") => {}
            Err(e) => return Err(e).context("DNS zone discovery failed; no mutation attempted"),
        }
        match candidate.split_once('.') {
            Some((_, suffix)) if suffix.contains('.') => candidate = suffix,
            _ => bail!("No accessible DNS zone found; specify the correct zone explicitly"),
        }
    }
}

#[derive(Debug)]
enum Plan<'a> {
    Unchanged,
    Create,
    Update(&'a DnsRecord),
}

fn plan<'a>(
    target: &Target,
    snapshot: &'a Snapshot,
    family: RecordType,
    ip: IpAddr,
) -> Result<Plan<'a>> {
    let mut matching = Vec::new();
    let mut alias = false;
    for r in &snapshot.records {
        let same_name = r.name.eq_ignore_ascii_case(&snapshot.name);
        let same_domain = r
            .domain
            .strip_suffix('.')
            .unwrap_or(&r.domain)
            .eq_ignore_ascii_case(&target.fqdn);
        if !same_name && !same_domain {
            continue;
        }
        if !same_name || !same_domain {
            bail!("Inconsistent DNS record identity; refusing mutation");
        }
        if matches!(r.record_type.as_str(), "CNAME" | "ALIAS") {
            alias = true;
        }
        if r.record_type == family_name(family) {
            matching.push(r);
        }
    }
    if matching.len() > 1 {
        bail!(
            "Multiple matching {} records; refusing ambiguous mutation",
            family_name(family)
        );
    }
    if let Some(r) = matching.first() {
        if r.ip()? == ip {
            return Ok(Plan::Unchanged);
        }
        if r.is_protected {
            bail!("Refusing to modify a protected DNS record");
        }
        if r.value.is_empty() {
            bail!("Missing canonical DNS record value");
        }
        if alias {
            bail!("Conflicting alias record; refusing mutation");
        }
        Ok(Plan::Update(r))
    } else {
        if alias {
            bail!("Conflicting alias record; refusing creation");
        }
        Ok(Plan::Create)
    }
}

/// Result of the management API stage only; authoritative publication is separate.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    PreservedNoIp,
    Unchanged { zone: String },
    WouldCreate { zone: String },
    WouldUpdate { zone: String, old_ip: IpAddr },
    ApiConfirmed { zone: String, task_id: String },
}

fn readback(
    api: &impl Backend,
    target: &Target,
    snapshot: &Snapshot,
    family: RecordType,
    ip: IpAddr,
) -> Result<bool> {
    let fresh = Snapshot {
        zone: snapshot.zone.clone(),
        name: snapshot.name.clone(),
        records: api.list(&snapshot.zone)?,
    };
    Ok(matches!(plan(target, &fresh, family, ip)?, Plan::Unchanged))
}

fn reconcile_failure(
    api: &impl Backend,
    target: &Target,
    snapshot: &Snapshot,
    family: RecordType,
    ip: IpAddr,
    failure: anyhow::Error,
) -> anyhow::Error {
    let state = match readback(api, target, snapshot, family, ip) {
        Ok(true) => "desired API state observed; task outcome not confirmed",
        Ok(false) => "desired API state not observed",
        Err(_) => "API state could not be reconciled",
    };
    failure.context(format!(
        "Mutation not confirmed ({state}); no second mutation submitted"
    ))
}

/// Execute one IP family without public DNS checks. Prefer the guarded API path for production.
pub fn reconcile(
    api: &DreamhostClient,
    target: &Target,
    family: RecordType,
    detected_ip: Option<IpAddr>,
    dry_run: bool,
) -> Result<Outcome> {
    execute(api, target, family, detected_ip, dry_run)
}

/// Production-oriented path: verify public delegation before writes and publication afterward.
/// A propagation timeout is an error, not a reason to repeat the mutation.
pub fn reconcile_verified(
    api: &DreamhostClient,
    target: &Target,
    family: RecordType,
    detected_ip: Option<IpAddr>,
    dry_run: bool,
) -> Result<Outcome> {
    reconcile_verified_with_guard(api, target, family, detected_ip, dry_run, || Ok(()))
}

/// Invoke the caller's durable guard immediately before a mutation.
pub fn reconcile_verified_with_guard(
    api: &DreamhostClient,
    target: &Target,
    family: RecordType,
    detected_ip: Option<IpAddr>,
    dry_run: bool,
    before_write: impl FnOnce() -> Result<()>,
) -> Result<Outcome> {
    let (outcome, authority) = reconcile_api_with_guard(
        api,
        target,
        family,
        detected_ip,
        dry_run,
        true,
        before_write,
    )?;
    if !dry_run
        && matches!(
            &outcome,
            Outcome::Unchanged { .. } | Outcome::ApiConfirmed { .. }
        )
    {
        authority
            .ok_or_else(|| anyhow!("Missing verified authority"))?
            .verify(
                target.fqdn(),
                detected_ip.ok_or_else(|| anyhow!("Missing desired IP"))?,
            )?;
    }
    Ok(outcome)
}

fn requires_preflight(verify_dns: bool, changing: bool) -> bool {
    verify_dns || changing
}

/// Complete the management API stage. Default mode checks public delegation only
/// when a change is planned. Optional verification also checks unchanged records.
/// The returned authority can be used for publication polling AFTER the caller
/// clears its mutation marker on API success. No polling is done here.
pub fn reconcile_api_with_guard(
    api: &DreamhostClient,
    target: &Target,
    family: RecordType,
    detected_ip: Option<IpAddr>,
    dry_run: bool,
    verify_dns: bool,
    before_write: impl FnOnce() -> Result<()>,
) -> Result<(Outcome, Option<Authority>)> {
    let mut authority = None;
    let outcome = execute_guarded_with_mutation(
        api,
        target,
        family,
        detected_ip,
        dry_run,
        |zone, changing| {
            if requires_preflight(verify_dns, changing) {
                let verified = Authority::discover(target.fqdn(), zone)?;
                verified.preflight(target.fqdn(), family)?;
                authority = Some(verified);
            }
            Ok(())
        },
        before_write,
    )?;
    Ok((outcome, authority))
}

fn execute(
    api: &impl Backend,
    target: &Target,
    family: RecordType,
    detected_ip: Option<IpAddr>,
    dry_run: bool,
) -> Result<Outcome> {
    execute_guarded(api, target, family, detected_ip, dry_run, |_| Ok(()))
}

fn execute_guarded(
    api: &impl Backend,
    target: &Target,
    family: RecordType,
    detected_ip: Option<IpAddr>,
    dry_run: bool,
    guard: impl FnOnce(&str) -> Result<()>,
) -> Result<Outcome> {
    execute_guarded_with_mutation(
        api,
        target,
        family,
        detected_ip,
        dry_run,
        |zone, _| guard(zone),
        || Ok(()),
    )
}

fn execute_guarded_with_mutation(
    api: &impl Backend,
    target: &Target,
    family: RecordType,
    detected_ip: Option<IpAddr>,
    dry_run: bool,
    guard: impl FnOnce(&str, bool) -> Result<()>,
    before_write: impl FnOnce() -> Result<()>,
) -> Result<Outcome> {
    let Some(ip) = detected_ip else {
        return Ok(Outcome::PreservedNoIp);
    };
    validate_wan(ip, family)?;
    let snapshot = resolve_zone(api, target)?;
    let action = plan(target, &snapshot, family, ip)?;
    guard(&snapshot.zone, !matches!(&action, Plan::Unchanged))
        .context("Public DNS preflight failed; no mutation attempted")?;
    let accepted = match action {
        Plan::Unchanged => {
            return Ok(Outcome::Unchanged {
                zone: snapshot.zone.clone(),
            })
        }
        Plan::Create if dry_run => {
            return Ok(Outcome::WouldCreate {
                zone: snapshot.zone.clone(),
            })
        }
        Plan::Update(old) if dry_run => {
            return Ok(Outcome::WouldUpdate {
                zone: snapshot.zone.clone(),
                old_ip: old.ip()?,
            })
        }
        Plan::Create => {
            before_write()?;
            api.create(&snapshot.zone, &snapshot.name, ip)
        }
        Plan::Update(old) => {
            before_write()?;
            api.update(&snapshot.zone, old, ip)
        }
    };
    let task = accepted.map_err(|e| reconcile_failure(api, target, &snapshot, family, ip, e))?;
    let task_id = task.task_id.clone();
    log::info!(
        "DreamHost accepted {} task {}",
        family_name(family),
        task_id
    );
    let completed = api
        .wait(task)
        .map_err(|e| reconcile_failure(api, target, &snapshot, family, ip, e))?;
    if completed.status != "success" || completed.task_id != task_id {
        return Err(reconcile_failure(
            api,
            target,
            &snapshot,
            family,
            ip,
            anyhow!("Unexpected task result"),
        ));
    }
    if !readback(api, target, &snapshot, family, ip)
        .context("Task succeeded but fresh API verification failed; no second mutation submitted")?
    {
        bail!("Task succeeded but desired API record not observed; no second mutation submitted");
    }
    Ok(Outcome::ApiConfirmed {
        zone: snapshot.zone,
        task_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::RefCell;
    use std::collections::VecDeque;

    #[derive(Default)]
    struct Fake {
        reads: RefCell<VecDeque<Result<Vec<DnsRecord>>>>,
        calls: RefCell<Vec<String>>,
        fail_submit: bool,
        fail_wait: bool,
    }
    impl Backend for Fake {
        fn list(&self, zone: &str) -> Result<Vec<DnsRecord>> {
            self.calls.borrow_mut().push(format!("GET {zone}"));
            self.reads
                .borrow_mut()
                .pop_front()
                .expect("unexpected read")
        }
        fn create(&self, zone: &str, name: &str, ip: IpAddr) -> Result<Task> {
            self.calls
                .borrow_mut()
                .push(format!("POST {zone} {name} {ip}"));
            self.submit()
        }
        fn update(&self, zone: &str, old: &DnsRecord, ip: IpAddr) -> Result<Task> {
            self.calls
                .borrow_mut()
                .push(format!("PUT {zone} {} {} {ip}", old.name, old.value));
            self.submit()
        }
        fn wait(&self, mut task: Task) -> Result<Task> {
            self.calls
                .borrow_mut()
                .push(format!("WAIT {}", task.task_id));
            if self.fail_wait {
                bail!("task not confirmed");
            }
            task.status = "success".into();
            Ok(task)
        }
    }
    impl Fake {
        fn new(reads: Vec<Result<Vec<DnsRecord>>>) -> Self {
            Self {
                reads: RefCell::new(reads.into()),
                ..Self::default()
            }
        }
        fn submit(&self) -> Result<Task> {
            if self.fail_submit {
                bail!("transport failed");
            }
            Ok(Task {
                task_id: "123".into(),
                status: "scheduled".into(),
            })
        }
        fn calls(&self) -> Vec<String> {
            self.calls.borrow().clone()
        }
    }
    fn record(ip: &str) -> DnsRecord {
        let ip_parsed: IpAddr = ip.parse().unwrap();
        DnsRecord {
            name: "home".into(),
            domain: "home.example.com".into(),
            record_type: family_name(RecordType::for_ip(ip_parsed)).into(),
            value: ip.into(),
            is_protected: false,
            managed_by: None,
            fields: json!({"ip":ip}),
        }
    }
    fn target() -> Target {
        Target::new("home.example.com", Some("example.com")).unwrap()
    }
    fn wan() -> IpAddr {
        "8.8.8.8".parse().unwrap()
    }
    fn run(api: &Fake, dry: bool) -> Result<Outcome> {
        execute(api, &target(), RecordType::A, Some(wan()), dry)
    }
    fn http(status: u16, code: &'static str) -> anyhow::Error {
        ApiError {
            status,
            code,
            correlation_id: "unavailable".into(),
        }
        .into()
    }

    #[test]
    fn verification_policy_defaults_to_preflight_only_for_changes() {
        assert!(!requires_preflight(false, false));
        assert!(requires_preflight(false, true));
        assert!(requires_preflight(true, false));
        assert!(requires_preflight(true, true));
    }
    #[test]
    fn policy_receives_plan_before_mutation() {
        let api = Fake::new(vec![
            Ok(vec![record("8.8.8.8")]),
            Ok(vec![record("1.1.1.1")]),
        ]);
        let unchanged = execute_guarded_with_mutation(
            &api,
            &target(),
            RecordType::A,
            Some(wan()),
            false,
            |_, changing| {
                assert!(!changing);
                Ok(())
            },
            || panic!("unchanged record attempted a write"),
        )
        .unwrap();
        assert!(matches!(unchanged, Outcome::Unchanged { .. }));
        let changed = execute_guarded_with_mutation(
            &api,
            &target(),
            RecordType::A,
            Some(wan()),
            true,
            |_, changing| {
                assert!(changing);
                Ok(())
            },
            || panic!("dry run attempted a write"),
        )
        .unwrap();
        assert!(matches!(changed, Outcome::WouldUpdate { .. }));
        assert_eq!(api.calls(), vec!["GET example.com", "GET example.com"]);
    }
    #[test]
    fn normalizes_names_and_checks_zone_boundary() {
        let t = Target::new("Home.Example.COM.", Some("EXAMPLE.COM.")).unwrap();
        assert_eq!(t.fqdn(), "home.example.com");
        assert_eq!(relative_name(t.fqdn(), "example.com").unwrap(), "home");
        assert_eq!(relative_name("example.com", "example.com").unwrap(), "@");
        assert!(Target::new("notexample.com", Some("example.com")).is_err());
        for invalid in [
            "example.com..",
            "foo..example.com",
            "a/b.example.com",
            "-x.example.com",
            "localhost",
        ] {
            assert!(Target::new(invalid, None).is_err());
        }
    }
    #[test]
    fn mutation_guard_not_called_for_dry_run() {
        let api = Fake::default();
        api.reads.borrow_mut().push_back(Ok(vec![]));
        let result = execute_guarded_with_mutation(
            &api,
            &target(),
            RecordType::A,
            Some(wan()),
            true,
            |_, _| Ok(()),
            || panic!("dry run attempted guard"),
        );
        assert!(matches!(result.unwrap(), Outcome::WouldCreate { .. }));
    }
    #[test]
    fn mutation_guard_failure_blocks_write() {
        let api = Fake::default();
        api.reads.borrow_mut().push_back(Ok(vec![]));
        assert!(execute_guarded_with_mutation(
            &api,
            &target(),
            RecordType::A,
            Some(wan()),
            false,
            |_, _| Ok(()),
            || bail!("pending mutation")
        )
        .is_err());
        assert_eq!(api.calls(), vec!["GET example.com"]);
    }
    #[test]
    fn failed_detection_preserves_both_families_without_api_calls() {
        let api = Fake::default();
        for f in [RecordType::A, RecordType::Aaaa] {
            assert_eq!(
                execute(&api, &target(), f, None, false).unwrap(),
                Outcome::PreservedNoIp
            );
        }
        assert!(api.calls().is_empty());
    }
    #[test]
    fn invalid_wan_addresses_never_reach_api() {
        let api = Fake::default();
        for s in [
            "192.168.1.2",
            "100.64.1.1",
            "127.0.0.1",
            "0.0.0.0",
            "192.0.2.1",
            "224.0.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "2001:db8::1",
        ] {
            let ip: IpAddr = s.parse().unwrap();
            assert!(execute(&api, &target(), RecordType::for_ip(ip), Some(ip), false).is_err());
        }
        assert!(execute(&api, &target(), RecordType::Aaaa, Some(wan()), false).is_err());
        assert!(api.calls().is_empty());
    }
    #[test]
    fn failed_delegation_preflight_blocks_mutation() {
        let api = Fake::new(vec![Ok(vec![record("1.1.1.1")])]);
        assert!(execute_guarded(
            &api,
            &target(),
            RecordType::A,
            Some(wan()),
            false,
            |_| bail!("delegation mismatch")
        )
        .is_err());
        assert_eq!(api.calls(), vec!["GET example.com"]);
    }
    #[test]
    fn unchanged_record_is_read_only() {
        let api = Fake::new(vec![Ok(vec![record("8.8.8.8")])]);
        assert_eq!(
            run(&api, false).unwrap(),
            Outcome::Unchanged {
                zone: "example.com".into()
            }
        );
        assert_eq!(api.calls(), vec!["GET example.com"]);
    }
    #[test]
    fn equivalent_ipv6_not_rewritten() {
        let api = Fake::new(vec![Ok(vec![record("2606:4700:4700:0:0:0:0:1111")])]);
        let out = execute(
            &api,
            &target(),
            RecordType::Aaaa,
            Some("2606:4700:4700::1111".parse().unwrap()),
            false,
        )
        .unwrap();
        assert!(matches!(out, Outcome::Unchanged { .. }));
        assert_eq!(api.calls().len(), 1);
    }
    #[test]
    fn dry_run_create_and_update_are_read_only() {
        let api = Fake::new(vec![Ok(vec![]), Ok(vec![record("1.1.1.1")])]);
        assert!(matches!(
            run(&api, true).unwrap(),
            Outcome::WouldCreate { .. }
        ));
        assert!(matches!(
            run(&api, true).unwrap(),
            Outcome::WouldUpdate { .. }
        ));
        assert_eq!(api.calls(), vec!["GET example.com", "GET example.com"]);
    }
    #[test]
    fn create_waits_and_verifies_fresh_state() {
        let api = Fake::new(vec![Ok(vec![]), Ok(vec![record("8.8.8.8")])]);
        assert!(matches!(
            run(&api, false).unwrap(),
            Outcome::ApiConfirmed { .. }
        ));
        assert_eq!(
            api.calls(),
            vec![
                "GET example.com",
                "POST example.com home 8.8.8.8",
                "WAIT 123",
                "GET example.com"
            ]
        );
    }
    #[test]
    fn update_preserves_canonical_value_and_waits() {
        let mut old = record("1.1.1.1");
        old.value = "canonical-from-api".into();
        let api = Fake::new(vec![Ok(vec![old]), Ok(vec![record("8.8.8.8")])]);
        assert!(matches!(
            run(&api, false).unwrap(),
            Outcome::ApiConfirmed { .. }
        ));
        assert_eq!(
            api.calls(),
            vec![
                "GET example.com",
                "PUT example.com home canonical-from-api 8.8.8.8",
                "WAIT 123",
                "GET example.com"
            ]
        );
    }
    #[test]
    fn protected_and_multiple_records_refused() {
        let mut protected = record("1.1.1.1");
        protected.is_protected = true;
        let api = Fake::new(vec![
            Ok(vec![protected]),
            Ok(vec![record("8.8.8.8"), record("1.1.1.1")]),
        ]);
        assert!(run(&api, false).is_err());
        assert!(run(&api, false).is_err());
        assert_eq!(api.calls().len(), 2);
    }
    #[test]
    fn conflicting_alias_and_inconsistent_identity_refused() {
        let mut alias = record("1.1.1.1");
        alias.record_type = "CNAME".into();
        let mut inconsistent = record("1.1.1.1");
        inconsistent.domain = "other.example.com".into();
        let api = Fake::new(vec![Ok(vec![alias]), Ok(vec![inconsistent])]);
        assert!(run(&api, false).is_err());
        assert!(run(&api, false).is_err());
        assert_eq!(api.calls().len(), 2);
    }
    #[test]
    fn other_family_and_unrelated_records_untouched() {
        let mut other = record("1.1.1.1");
        other.name = "elsewhere".into();
        other.domain = "elsewhere.example.com".into();
        let api = Fake::new(vec![Ok(vec![other, record("2606:4700:4700::1111")])]);
        assert!(matches!(
            run(&api, true).unwrap(),
            Outcome::WouldCreate { .. }
        ));
        assert_eq!(api.calls().len(), 1);
    }
    #[test]
    fn auto_zone_discovery_only_falls_back_on_known_missing_zone() {
        let api = Fake::new(vec![
            Err(http(404, "domain_not_found")),
            Ok(vec![record("8.8.8.8")]),
        ]);
        let t = Target::new("home.example.com", None).unwrap();
        assert!(matches!(
            execute(&api, &t, RecordType::A, Some(wan()), true).unwrap(),
            Outcome::Unchanged { .. }
        ));
        assert_eq!(api.calls(), vec!["GET home.example.com", "GET example.com"]);
    }
    #[test]
    fn permission_and_unknown_404_stop_discovery() {
        let t = Target::new("home.example.com", None).unwrap();
        for err in [
            http(403, "forbidden"),
            http(404, "unknown"),
            anyhow!("network failed"),
        ] {
            let api = Fake::new(vec![Err(err)]);
            assert!(execute(&api, &t, RecordType::A, Some(wan()), false).is_err());
            assert_eq!(api.calls(), vec!["GET home.example.com"]);
        }
    }
    #[test]
    fn delegated_zone_candidate_uses_apex() {
        let api = Fake::new(vec![
            Ok(vec![]),
            Ok(vec![DnsRecord {
                name: "@".into(),
                ..record("8.8.8.8")
            }]),
        ]);
        let t = Target::new("home.example.com", None).unwrap();
        assert!(matches!(
            execute(&api, &t, RecordType::A, Some(wan()), false).unwrap(),
            Outcome::ApiConfirmed { .. }
        ));
        assert_eq!(
            api.calls(),
            vec![
                "GET home.example.com",
                "POST home.example.com @ 8.8.8.8",
                "WAIT 123",
                "GET home.example.com"
            ]
        );
    }
    #[test]
    fn unknown_write_outcome_reconciles_without_repeating_mutation() {
        let api = Fake {
            fail_submit: true,
            ..Fake::new(vec![Ok(vec![]), Ok(vec![record("8.8.8.8")])])
        };
        let e = run(&api, false).unwrap_err().to_string();
        assert!(e.contains("desired API state observed"));
        assert_eq!(
            api.calls(),
            vec![
                "GET example.com",
                "POST example.com home 8.8.8.8",
                "GET example.com"
            ]
        );
    }
    #[test]
    fn task_failure_reconciles_but_never_reports_success() {
        let api = Fake {
            fail_wait: true,
            ..Fake::new(vec![Ok(vec![]), Ok(vec![record("8.8.8.8")])])
        };
        assert!(run(&api, false).is_err());
        assert_eq!(
            api.calls(),
            vec![
                "GET example.com",
                "POST example.com home 8.8.8.8",
                "WAIT 123",
                "GET example.com"
            ]
        );
    }
    #[test]
    fn task_success_without_readback_is_failure() {
        let api = Fake::new(vec![Ok(vec![]), Ok(vec![])]);
        assert!(run(&api, false).is_err());
        assert_eq!(api.calls().len(), 4);
    }
    #[test]
    fn missing_zone_never_creates_records() {
        let api = Fake::new(vec![Err(http(404, "domain_not_found"))]);
        assert!(run(&api, false).is_err());
        assert_eq!(api.calls(), vec!["GET example.com"]);
    }
}

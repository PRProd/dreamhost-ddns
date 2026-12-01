//! Public DNS delegation discovery and direct authoritative verification.
//! No system resolver, recursive cache, or external dig binary is used for target records.
use crate::dreamhost::RecordType as Family;
use anyhow::{anyhow, bail, Result};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::thread;
use std::time::{Duration, Instant};

const ROOTS: &[&str] = &[
    "198.41.0.4",
    "192.5.5.241",
    "192.33.4.12",
    "2001:503:ba3e::2:30",
    "2001:500:2::c",
];
// Only used to resolve nameserver hostnames when referral glue is unavailable.
const BOOTSTRAP: &[&str] = &[
    "1.1.1.1",
    "8.8.8.8",
    "2606:4700:4700::1111",
    "2001:4860:4860::8888",
];
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(120);
const VERIFY_TIMEOUT: Duration = Duration::from_secs(900);
const POLL: Duration = Duration::from_secs(10);

#[derive(Clone, Debug)]
struct Server {
    name: String,
    addresses: Vec<IpAddr>,
}

#[derive(Debug)]
pub struct Authority {
    zone: Name,
    servers: Vec<Server>,
}

fn absolute(s: &str) -> Result<Name> {
    if s == "." {
        return Ok(Name::root());
    }
    let fqdn = format!("{}.", s.strip_suffix('.').unwrap_or(s));
    Ok(Name::from_ascii(fqdn)?)
}
fn kind(family: Family) -> RecordType {
    match family {
        Family::A => RecordType::A,
        Family::Aaaa => RecordType::AAAA,
    }
}
fn remaining(deadline: Instant) -> Result<Duration> {
    let d = deadline.saturating_duration_since(Instant::now());
    if d.is_zero() {
        bail!("DNS deadline reached");
    }
    Ok(d.min(QUERY_TIMEOUT))
}
fn read_all(stream: &mut TcpStream, mut buf: &mut [u8], deadline: Instant) -> Result<()> {
    while !buf.is_empty() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        let n = stream.read(buf)?;
        if n == 0 {
            bail!("Incomplete DNS TCP response");
        }
        buf = &mut buf[n..];
    }
    Ok(())
}
fn response_matches(request: &Message, response: &Message) -> bool {
    response.metadata.id == request.metadata.id
        && response.metadata.message_type == MessageType::Response
        && response.metadata.op_code == OpCode::Query
        && response.queries == request.queries
}
fn wire_query(
    addr: IpAddr,
    name: &Name,
    ty: RecordType,
    recursive: bool,
    deadline: Instant,
) -> Result<Message> {
    let deadline = deadline.min(Instant::now() + QUERY_TIMEOUT);
    let mut request = Message::new(rand::random(), MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = recursive;
    request.add_query(Query::query(name.clone(), ty));
    let bytes = request.to_vec()?;
    let peer = SocketAddr::new(addr, 53);
    let socket = UdpSocket::bind(if addr.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    socket.connect(peer)?;
    socket.set_write_timeout(Some(remaining(deadline)?))?;
    socket.send(&bytes)?;
    let mut buf = vec![0; 65535];
    socket.set_read_timeout(Some(remaining(deadline)?))?;
    let n = socket.recv(&mut buf)?;
    // A truncated UDP packet can end in an incomplete RR. Inspect the header first.
    if n < 12 || u16::from_be_bytes([buf[0], buf[1]]) != request.metadata.id || buf[2] & 0x80 == 0 {
        bail!("Invalid DNS response header");
    }
    let reply = if buf[2] & 0x02 != 0 {
        let mut tcp = TcpStream::connect_timeout(&peer, remaining(deadline)?)?;
        tcp.set_write_timeout(Some(remaining(deadline)?))?;
        let mut frame = Vec::with_capacity(bytes.len() + 2);
        frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        frame.extend_from_slice(&bytes);
        tcp.write_all(&frame)?;
        let mut len = [0; 2];
        read_all(&mut tcp, &mut len, deadline)?;
        let mut data = vec![0; u16::from_be_bytes(len) as usize];
        read_all(&mut tcp, &mut data, deadline)?;
        Message::from_vec(&data)?
    } else {
        Message::from_vec(&buf[..n])?
    };
    if !response_matches(&request, &reply) || reply.metadata.truncation {
        bail!("DNS response does not match query");
    }
    Ok(reply)
}

trait Transport {
    fn ask(
        &self,
        addr: IpAddr,
        name: &Name,
        ty: RecordType,
        recursive: bool,
        deadline: Instant,
    ) -> Result<Message>;
}
struct Network;
impl Transport for Network {
    fn ask(
        &self,
        addr: IpAddr,
        name: &Name,
        ty: RecordType,
        recursive: bool,
        deadline: Instant,
    ) -> Result<Message> {
        wire_query(addr, name, ty, recursive, deadline)
    }
}
fn in_owner(r: &Record, name: &Name) -> bool {
    r.dns_class == DNSClass::IN && &r.name == name
}
fn addresses(records: &[Record], name: &Name) -> BTreeSet<IpAddr> {
    records
        .iter()
        .filter(|r| in_owner(r, name))
        .filter_map(|r| match &r.data {
            RData::A(ip) => Some(IpAddr::V4(ip.0)),
            RData::AAAA(ip) => Some(IpAddr::V6(ip.0)),
            _ => None,
        })
        .collect()
}
fn ns_names(records: &[Record], name: &Name) -> BTreeSet<Name> {
    records
        .iter()
        .filter(|r| in_owner(r, name))
        .filter_map(|r| match &r.data {
            RData::NS(ns) => Some(ns.0.clone()),
            _ => None,
        })
        .collect()
}
fn serial(records: &[Record], name: &Name) -> Option<u32> {
    records
        .iter()
        .filter(|r| in_owner(r, name))
        .find_map(|r| match &r.data {
            RData::SOA(soa) => Some(soa.serial),
            _ => None,
        })
}
fn has_alias(message: &Message) -> bool {
    message.answers.iter().any(|r| {
        matches!(r.record_type(), RecordType::CNAME | RecordType::ANAME)
            || u16::from(r.record_type()) == 39
    })
}
fn normal_rcode(message: &Message) -> bool {
    matches!(
        message.metadata.response_code,
        ResponseCode::NoError | ResponseCode::NXDomain
    )
}
fn ask_server(
    net: &impl Transport,
    server: &Server,
    name: &Name,
    ty: RecordType,
    deadline: Instant,
) -> Result<Message> {
    for addr in &server.addresses {
        if Instant::now() >= deadline {
            break;
        }
        match net.ask(*addr, name, ty, false, deadline) {
            Ok(m) if normal_rcode(&m) => {
                log::debug!(
                    "DNS {} {:?} via {} ({}) AA={} RCODE={:?}",
                    name,
                    ty,
                    server.name,
                    addr,
                    m.metadata.authoritative,
                    m.metadata.response_code
                );
                return Ok(m);
            }
            _ => continue,
        }
    }
    bail!("No usable DNS reply from {}", server.name)
}
#[derive(Debug, PartialEq, Eq)]
enum Cut {
    Delegated(BTreeSet<Name>),
    NotDelegated,
}
fn classify_cut(message: &Message, name: &Name, parent: &Name) -> Result<Cut> {
    if !normal_rcode(message) || has_alias(message) {
        bail!("Unexpected DNS response during zone discovery");
    }
    if message.metadata.response_code == ResponseCode::NoError {
        let names = if message.metadata.authoritative {
            ns_names(&message.answers, name)
        } else {
            ns_names(&message.authorities, name)
        };
        if !names.is_empty() {
            return Ok(Cut::Delegated(names));
        }
    }
    if message.metadata.authoritative
        && message.answers.is_empty()
        && serial(&message.authorities, parent).is_some()
    {
        return Ok(Cut::NotDelegated);
    }
    bail!("DNS response does not establish delegation or authoritative absence")
}
fn root_servers() -> Vec<Server> {
    // Separate identities, with IPv6 alternatives grouped with their corresponding root.
    vec![
        Server {
            name: "a.root-servers.net".into(),
            addresses: vec![ROOTS[0].parse().unwrap(), ROOTS[3].parse().unwrap()],
        },
        Server {
            name: "f.root-servers.net".into(),
            addresses: vec![ROOTS[1].parse().unwrap()],
        },
        Server {
            name: "c.root-servers.net".into(),
            addresses: vec![ROOTS[2].parse().unwrap(), ROOTS[4].parse().unwrap()],
        },
    ]
}
fn usable_ns_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            !v.is_private()
                && !v.is_loopback()
                && !v.is_link_local()
                && !v.is_multicast()
                && !v.is_broadcast()
                && !v.is_documentation()
                && v.octets()[0] != 0
                && v.octets()[0] < 240
        }
        IpAddr::V6(v) => {
            v.segments()[0] & 0xe000 == 0x2000
                && !(v.segments()[0] == 0x2001 && v.segments()[1] == 0x0db8)
        }
    }
}
fn resolve_ns(
    net: &impl Transport,
    name: &Name,
    glue: &BTreeSet<IpAddr>,
    deadline: Instant,
) -> Result<Vec<IpAddr>> {
    let mut ips = glue
        .iter()
        .copied()
        .filter(|ip| usable_ns_address(*ip))
        .collect::<BTreeSet<_>>();
    // Use in-bailiwick glue first; resolve missing address families via public recursive DNS.
    for ty in [RecordType::A, RecordType::AAAA] {
        if ips.iter().any(|ip| ip.is_ipv4() == (ty == RecordType::A)) {
            continue;
        }
        for raw in BOOTSTRAP {
            if Instant::now() >= deadline {
                break;
            }
            if let Ok(m) = net.ask(raw.parse().unwrap(), name, ty, true, deadline) {
                if normal_rcode(&m) {
                    ips.extend(
                        addresses(&m.answers, name)
                            .into_iter()
                            .filter(|ip| usable_ns_address(*ip)),
                    );
                    break;
                }
            }
        }
    }
    if ips.is_empty() {
        bail!("No addresses found for authoritative nameserver {}", name);
    }
    Ok(ips.into_iter().collect())
}
fn discover(
    net: &impl Transport,
    fqdn: &str,
    expected: &str,
    deadline: Instant,
) -> Result<Authority> {
    let target = absolute(fqdn)?;
    let expected = absolute(expected)?;
    let labels: Vec<_> = fqdn.trim_end_matches('.').split('.').collect();
    if labels.len() < 2 || labels.iter().any(|s| s.is_empty()) {
        bail!("Invalid DNS target");
    }
    let mut zone = Name::root();
    let mut servers = root_servers();
    for i in (0..labels.len()).rev() {
        let candidate = absolute(&labels[i..].join("."))?;
        let mut agreed = None;
        let mut glue_records = Vec::new();
        let mut count = 0;
        // Require two agreeing parent identities when there are at least two.
        let needed = servers.len().min(2);
        for server in &servers {
            let Ok(message) = ask_server(net, server, &candidate, RecordType::NS, deadline) else {
                continue;
            };
            let cut = classify_cut(&message, &candidate, &zone)?;
            if agreed.as_ref().is_some_and(|previous| previous != &cut) {
                bail!(
                    "Parent nameservers disagree about delegation of {}",
                    candidate
                );
            }
            agreed = Some(cut);
            glue_records.extend_from_slice(&message.additionals);
            count += 1;
            if count == needed {
                break;
            }
        }
        if count != needed {
            bail!(
                "Insufficient independent DNS delegation replies for {}",
                candidate
            );
        }
        if let Some(Cut::Delegated(names)) = agreed {
            let mut next = Vec::new();
            for name in names {
                let glue = if candidate.zone_of(&name) {
                    addresses(&glue_records, &name)
                } else {
                    BTreeSet::new()
                };
                let addresses = resolve_ns(net, &name, &glue, deadline)?;
                next.push(Server {
                    name: name.to_ascii(),
                    addresses,
                });
            }
            zone = candidate;
            servers = next;
        }
    }
    if zone != expected || !zone.zone_of(&target) {
        bail!(
            "API zone {} differs from public DNS authority {}; refusing mutation",
            expected,
            zone
        );
    }
    let authority = Authority { zone, servers };
    // Confirm every selected identity is authoritative for this exact zone and agrees on its NS set.
    let delegated: BTreeSet<_> = authority
        .servers
        .iter()
        .map(|s| absolute(&s.name))
        .collect::<Result<_>>()?;
    for server in &authority.servers {
        let soa = ask_server(net, server, &authority.zone, RecordType::SOA, deadline)?;
        if !soa.metadata.authoritative
            || soa.metadata.response_code != ResponseCode::NoError
            || serial(&soa.answers, &authority.zone).is_none()
        {
            bail!(
                "Nameserver {} is not authoritative for selected zone",
                server.name
            );
        }
        let ns = ask_server(net, server, &authority.zone, RecordType::NS, deadline)?;
        if !ns.metadata.authoritative
            || ns.metadata.response_code != ResponseCode::NoError
            || ns_names(&ns.answers, &authority.zone) != delegated
        {
            bail!("Child NS set differs from delegation on {}", server.name);
        }
    }
    log::info!(
        "DNS_DELEGATION=PASS zone={} nameservers={}",
        authority.zone,
        authority.servers.len()
    );
    Ok(authority)
}
fn authoritative_addresses(
    message: &Message,
    target: &Name,
    zone: &Name,
    ty: RecordType,
) -> Result<BTreeSet<IpAddr>> {
    if !message.metadata.authoritative || !normal_rcode(message) || has_alias(message) {
        bail!("Non-authoritative, alias or failed DNS response");
    }
    let ips = addresses(&message.answers, target)
        .into_iter()
        .filter(|ip| ip.is_ipv4() == (ty == RecordType::A))
        .collect::<BTreeSet<_>>();
    if message.metadata.response_code == ResponseCode::NXDomain && !ips.is_empty() {
        bail!("Inconsistent NXDOMAIN response");
    }
    if ips.is_empty() && serial(&message.authorities, zone).is_none() {
        bail!("Missing authoritative negative SOA for selected zone");
    }
    Ok(ips)
}
fn preflight(
    net: &impl Transport,
    authority: &Authority,
    fqdn: &str,
    family: Family,
    deadline: Instant,
) -> Result<()> {
    let target = absolute(fqdn)?;
    if !authority.zone.zone_of(&target) {
        bail!("Target outside verified zone");
    }
    for server in &authority.servers {
        let m = ask_server(net, server, &target, kind(family), deadline)?;
        authoritative_addresses(&m, &target, &authority.zone, kind(family))?;
    }
    Ok(())
}
fn sample(
    net: &impl Transport,
    authority: &Authority,
    target: &Name,
    ip: IpAddr,
    deadline: Instant,
) -> bool {
    let ty = kind(Family::for_ip(ip));
    let expected = BTreeSet::from([ip]);
    let mut confirmed = 0;
    for server in &authority.servers {
        let result = ask_server(net, server, target, ty, deadline)
            .and_then(|m| authoritative_addresses(&m, target, &authority.zone, ty));
        match result {
            Ok(ips) if ips == expected => {
                confirmed += 1;
                log::debug!("DNS {} MATCH", server.name);
            }
            other => {
                log::info!("DNS {} not confirmed: {:?}", server.name, other);
                if let Ok(soa) = ask_server(net, server, &authority.zone, RecordType::SOA, deadline)
                {
                    if soa.metadata.authoritative {
                        log::debug!(
                            "SOA_SAMPLE {} serial={:?}",
                            server.name,
                            serial(&soa.answers, &authority.zone)
                        );
                    }
                }
            }
        }
    }
    log::info!(
        "DNS_PUBLISH: {}/{} authoritative nameservers confirmed",
        confirmed,
        authority.servers.len()
    );
    confirmed == authority.servers.len() && confirmed != 0
}
fn advance_streak(streak: u8, matched: bool) -> u8 {
    if matched {
        streak.saturating_add(1)
    } else {
        0
    }
}
impl Authority {
    /// Verify the selected API zone against public DNS before permitting a write.
    pub fn discover(fqdn: &str, zone: &str) -> Result<Self> {
        discover(&Network, fqdn, zone, Instant::now() + DISCOVERY_TIMEOUT)
    }
    pub fn preflight(&self, fqdn: &str, family: Family) -> Result<()> {
        preflight(
            &Network,
            self,
            fqdn,
            family,
            Instant::now() + DISCOVERY_TIMEOUT,
        )
    }
    /// Require two successive complete observations of the exact single-address RRset.
    pub fn verify(&self, fqdn: &str, ip: IpAddr) -> Result<()> {
        let target = absolute(fqdn)?;
        if !self.zone.zone_of(&target) {
            bail!("Target outside verified zone");
        }
        let deadline = Instant::now() + VERIFY_TIMEOUT;
        let mut streak = 0;
        loop {
            if Instant::now() >= deadline {
                break;
            }
            streak = advance_streak(streak, sample(&Network, self, &target, ip, deadline));
            if streak >= 2 {
                log::info!("DNS_PUBLICATION=PASS consecutive=2/2");
                return Ok(());
            }
            if deadline.saturating_duration_since(Instant::now()) <= POLL {
                break;
            }
            thread::sleep(POLL);
        }
        Err(anyhow!("Authoritative DNS publication unconfirmed; no additional mutation should be submitted solely for propagation delay"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::rdata::{A, AAAA, CNAME, NS, SOA};
    fn name(s: &str) -> Name {
        absolute(s).unwrap()
    }
    fn reply(aa: bool, code: ResponseCode) -> Message {
        let mut m = Message::response(0, OpCode::Query);
        m.metadata.authoritative = aa;
        m.metadata.response_code = code;
        m
    }
    fn rr(owner: &str, data: RData) -> Record {
        Record::from_rdata(name(owner), 300, data)
    }
    fn soa(zone: &str) -> Record {
        rr(
            zone,
            RData::SOA(SOA::new(
                name("ns.example.com"),
                name("hostmaster.example.com"),
                123,
                60,
                60,
                60,
                60,
            )),
        )
    }
    #[test]
    fn parent_referral() {
        let mut m = reply(false, ResponseCode::NoError);
        m.add_authority(rr("example.com", RData::NS(NS(name("ns.example.com")))));
        assert_eq!(
            classify_cut(&m, &name("example.com"), &name("com")).unwrap(),
            Cut::Delegated(BTreeSet::from([name("ns.example.com")]))
        );
    }
    #[test]
    fn authoritative_child_ns() {
        let mut m = reply(true, ResponseCode::NoError);
        m.add_answer(rr("example.com", RData::NS(NS(name("ns.example.com")))));
        assert!(matches!(
            classify_cut(&m, &name("example.com"), &name("com")).unwrap(),
            Cut::Delegated(_)
        ));
    }
    #[test]
    fn absent_child_requires_parent_soa() {
        let mut m = reply(true, ResponseCode::NXDomain);
        assert!(classify_cut(&m, &name("home.example.com"), &name("example.com")).is_err());
        m.add_authority(soa("example.com"));
        assert_eq!(
            classify_cut(&m, &name("home.example.com"), &name("example.com")).unwrap(),
            Cut::NotDelegated
        );
    }
    #[test]
    fn wrong_negative_zone_refused() {
        let mut m = reply(true, ResponseCode::NoError);
        m.add_authority(soa("other.example.com"));
        assert!(classify_cut(&m, &name("home.example.com"), &name("example.com")).is_err());
    }
    #[test]
    fn referral_owner_must_match() {
        let mut m = reply(false, ResponseCode::NoError);
        m.add_authority(rr("other.com", RData::NS(NS(name("ns.other.com")))));
        assert!(classify_cut(&m, &name("example.com"), &name("com")).is_err());
    }
    #[test]
    fn direct_a_and_aaaa() {
        let mut m = reply(true, ResponseCode::NoError);
        m.add_answer(rr(
            "home.example.com",
            RData::A(A("8.8.8.8".parse().unwrap())),
        ));
        m.add_answer(rr(
            "home.example.com",
            RData::AAAA(AAAA("2606:4700::1111".parse().unwrap())),
        ));
        for (ty, ip) in [
            (RecordType::A, "8.8.8.8"),
            (RecordType::AAAA, "2606:4700::1111"),
        ] {
            assert_eq!(
                authoritative_addresses(&m, &name("home.example.com"), &name("example.com"), ty)
                    .unwrap(),
                BTreeSet::from([ip.parse().unwrap()])
            );
        }
    }
    #[test]
    fn rejects_cached_and_alias_answers() {
        let mut m = reply(false, ResponseCode::NoError);
        m.add_answer(rr(
            "home.example.com",
            RData::A(A("8.8.8.8".parse().unwrap())),
        ));
        let target = name("home.example.com");
        let zone = name("example.com");
        assert!(authoritative_addresses(&m, &target, &zone, RecordType::A).is_err());
        m.metadata.authoritative = true;
        m.add_answer(rr(
            "home.example.com",
            RData::CNAME(CNAME(name("other.example.com"))),
        ));
        assert!(authoritative_addresses(&m, &target, &zone, RecordType::A).is_err());
    }
    #[test]
    fn negative_is_not_publication() {
        let mut m = reply(true, ResponseCode::NXDomain);
        m.add_authority(soa("example.com"));
        assert!(authoritative_addresses(
            &m,
            &name("home.example.com"),
            &name("example.com"),
            RecordType::A
        )
        .unwrap()
        .is_empty());
    }
    #[test]
    fn exact_rrset_not_just_contains() {
        let mut m = reply(true, ResponseCode::NoError);
        for ip in ["8.8.8.8", "1.1.1.1"] {
            m.add_answer(rr("home.example.com", RData::A(A(ip.parse().unwrap()))));
        }
        let ips = authoritative_addresses(
            &m,
            &name("home.example.com"),
            &name("example.com"),
            RecordType::A,
        )
        .unwrap();
        assert_ne!(ips, BTreeSet::from(["8.8.8.8".parse().unwrap()]));
    }
    #[test]
    fn confirmation_resets_on_disagreement() {
        let mut n = 0;
        for observed in [true, false, true, true] {
            n = advance_streak(n, observed);
        }
        assert_eq!(n, 2);
        assert_eq!(advance_streak(n, false), 0);
    }
    #[test]
    fn transaction_identity_checked() {
        let mut req = Message::new(11, MessageType::Query, OpCode::Query);
        req.add_query(Query::query(name("example.com"), RecordType::A));
        let mut resp = req.clone();
        resp.metadata.message_type = MessageType::Response;
        assert!(response_matches(&req, &resp));
        resp.metadata.id = 12;
        assert!(!response_matches(&req, &resp));
    }
    #[test]
    fn wire_codec_preserves_query_identity_and_flags() {
        let mut request = Message::new(0x1234, MessageType::Query, OpCode::Query);
        request.add_query(Query::query(name("home.example.com"), RecordType::AAAA));
        let encoded = request.to_vec().unwrap();
        assert_eq!(&encoded[..4], &[0x12, 0x34, 0, 0]);
        let decoded = Message::from_vec(&encoded).unwrap();
        assert_eq!(decoded.metadata.id, request.metadata.id);
        assert_eq!(decoded.queries, request.queries);
        assert!(!decoded.metadata.recursion_desired);
        let mut response = decoded.into_response();
        response.metadata.authoritative = true;
        response.add_answer(rr(
            "home.example.com",
            RData::AAAA(AAAA("2606:4700::1111".parse().unwrap())),
        ));
        let response = Message::from_vec(&response.to_vec().unwrap()).unwrap();
        assert!(response_matches(&request, &response));
        assert!(response.metadata.authoritative);
        assert_eq!(
            authoritative_addresses(
                &response,
                &name("home.example.com"),
                &name("example.com"),
                RecordType::AAAA
            )
            .unwrap(),
            BTreeSet::from(["2606:4700::1111".parse().unwrap()])
        );
    }
}

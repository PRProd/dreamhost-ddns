//! Public address detection: no DNS writes, no API credentials.
use dreamhost_ddns::ddns::validate_wan;
use dreamhost_ddns::dreamhost::RecordType;
use reqwest::blocking::Client;
use std::io::Read;
use std::net::IpAddr;
use std::sync::mpsc;
use std::thread;

const V4: &[&str] = &[
    "https://icanhazip.com",
    "https://api.ipify.org",
    "https://ident.me",
    "https://ifconfig.me/ip",
    "https://checkip.amazonaws.com",
];
const V6: &[&str] = &[
    "https://api64.ipify.org",
    "https://ipv6.icanhazip.com",
    "https://v6.ident.me",
    "https://api-ipv6.ip.sb/ip",
    "https://ifconfig.co/ip",
];

pub fn detect(client: &Client, family: RecordType) -> Option<IpAddr> {
    detect_from(
        client,
        family,
        match family {
            RecordType::A => V4,
            RecordType::Aaaa => V6,
        },
    )
}
fn parse_address(text: &str, family: RecordType) -> Option<IpAddr> {
    let ip = text.trim().parse().ok()?;
    validate_wan(ip, family).ok()?;
    Some(ip)
}
fn detect_from(client: &Client, family: RecordType, services: &[&str]) -> Option<IpAddr> {
    thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        for &url in services {
            let tx = tx.clone();
            scope.spawn(move || {
                let Ok(response) = client.get(url).send().and_then(|r| r.error_for_status()) else {
                    return;
                };
                let mut text = String::new();
                if response.take(129).read_to_string(&mut text).is_err() || text.len() > 128 {
                    return;
                }
                if let Some(ip) = parse_address(&text, family) {
                    let _ = tx.send(ip);
                }
            });
        }
        drop(tx);
        rx.recv().ok()
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    use httpmock::prelude::{MockServer, GET};
    #[test]
    fn validates_family_and_public_ip() {
        assert_eq!(
            parse_address("8.8.8.8\n", RecordType::A),
            Some("8.8.8.8".parse().unwrap())
        );
        for value in ["192.168.1.1", "::1", "2606:4700::1111", "garbage"] {
            assert!(parse_address(value, RecordType::A).is_none());
        }
    }
    #[test]
    fn failed_http_status_is_not_an_ip() {
        let s = MockServer::start();
        let m = s.mock(|w, t| {
            w.method(GET).path("/ip");
            t.status(503).body("8.8.8.8");
        });
        let c = Client::builder()
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .unwrap();
        assert_eq!(detect_from(&c, RecordType::A, &[&s.url("/ip")]), None);
        m.assert();
    }
    #[test]
    fn valid_service_wins_over_invalid_response() {
        let s = MockServer::start();
        let bad = s.mock(|w, t| {
            w.method(GET).path("/bad");
            t.status(200).body("127.0.0.1");
        });
        let good = s.mock(|w, t| {
            w.method(GET).path("/good");
            t.status(200).body("8.8.8.8\n");
        });
        let c = Client::builder()
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .unwrap();
        assert_eq!(
            detect_from(&c, RecordType::A, &[&s.url("/bad"), &s.url("/good")]),
            Some("8.8.8.8".parse().unwrap())
        );
        bad.assert();
        good.assert();
    }
}

//! DreamHost v1 DNS API transport. No DNS update policy lives here.
use anyhow::{anyhow, bail, Context, Result};
use reqwest::blocking::Client;
use reqwest::header::{HeaderValue, ACCEPT, AUTHORIZATION, RETRY_AFTER};
use reqwest::{Method, StatusCode, Url};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::json;
use std::fmt;
use std::net::IpAddr;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecordType {
    A,
    #[serde(rename = "AAAA")]
    Aaaa,
}

impl RecordType {
    pub fn for_ip(ip: IpAddr) -> Self {
        if ip.is_ipv4() {
            Self::A
        } else {
            Self::Aaaa
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct Identity {
    #[serde(rename = "apiKey")]
    pub api_key: ApiKeyIdentity,
}

#[derive(Debug, Deserialize)]
pub struct ApiKeyIdentity {
    pub name: String,
    pub permissions: Vec<String>,
}

impl Identity {
    pub fn has_dns_permissions(&self) -> bool {
        ["dns:read", "dns:write"]
            .iter()
            .all(|p| self.api_key.permissions.iter().any(|v| v.as_str() == *p))
    }
}

#[derive(Clone, Debug, Deserialize)]
pub struct DnsRecord {
    pub name: String,
    pub domain: String,
    #[serde(rename = "type")]
    pub record_type: String,
    pub value: String,
    #[serde(rename = "isProtected")]
    pub is_protected: bool,
    #[serde(rename = "managedBy")]
    pub managed_by: Option<String>,
    pub fields: serde_json::Value,
}

impl DnsRecord {
    pub fn ip(&self) -> Result<IpAddr> {
        let ip: IpAddr = self
            .fields
            .get("ip")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow!("DNS record has no IP field"))?
            .parse()
            .context("Invalid DNS IP field")?;
        if !matches!(
            (self.record_type.as_str(), ip),
            ("A", IpAddr::V4(_)) | ("AAAA", IpAddr::V6(_))
        ) {
            bail!("DNS record type and IP family do not match");
        }
        Ok(ip)
    }
}

#[derive(Deserialize)]
struct Records {
    data: Vec<DnsRecord>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Task {
    #[serde(rename = "taskId")]
    pub task_id: String,
    pub status: String,
}

/// Structured HTTP failure; callers can distinguish missing zones from empty lists.
#[derive(Debug)]
pub struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub correlation_id: String,
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DreamHost HTTP {} (code={}, correlation_id={})",
            self.status, self.code, self.correlation_id
        )
    }
}
impl std::error::Error for ApiError {}

#[derive(Clone, Copy)]
struct Policy {
    request_timeout: Duration,
    operation_timeout: Duration,
    poll_interval: Duration,
    retry_base: Duration,
    attempts: u32,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            request_timeout: Duration::from_secs(15),
            operation_timeout: Duration::from_secs(300),
            poll_interval: Duration::from_secs(10),
            retry_base: Duration::from_secs(1),
            attempts: 4,
        }
    }
}

pub struct DreamhostClient {
    client: Client,
    auth: HeaderValue,
    base: Url,
    policy: Policy,
}

// UUID v4, using the existing rand dependency. Each logical write owns one key.
fn idempotency_key() -> String {
    let mut bytes = rand::random::<[u8; 16]>();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = format!("{:032x}", u128::from_be_bytes(bytes));
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

fn valid_task_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 19
        && !id.starts_with('0')
        && id.bytes().all(|b| b.is_ascii_digit())
        && id.parse::<u64>().is_ok_and(|v| v <= i64::MAX as u64)
}

// Avoid logging arbitrary response text, which could contain credentials.
fn safe_code(s: &str) -> &'static str {
    match s.to_ascii_lowercase().as_str() {
        "invalid_parameter" => "invalid_parameter",
        "forbidden" => "forbidden",
        "not_authorized" => "not_authorized",
        "domain_not_found" => "domain_not_found",
        "dns_record_not_found" => "dns_record_not_found",
        "dns_record_protected" => "dns_record_protected",
        "dns_record_already_exists" => "dns_record_already_exists",
        "dns_record_coexistence_not_allowed" => "dns_record_coexistence_not_allowed",
        "idempotency_key_in_progress" => "idempotency_key_in_progress",
        "idempotency_key_conflict" => "idempotency_key_conflict",
        "idempotency_key_result_unavailable" => "idempotency_key_result_unavailable",
        "operation_in_progress" => "operation_in_progress",
        "rate_limit_exceeded" => "rate_limit_exceeded",
        "internal_server_error" => "internal_server_error",
        "service_unavailable" => "service_unavailable",
        _ => "unknown",
    }
}

fn correlation_id(s: &str) -> Option<&str> {
    (s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        }))
    .then_some(s)
}

fn sleep_before(deadline: Instant, delay: Duration) -> Result<()> {
    if delay >= deadline.saturating_duration_since(Instant::now()) {
        bail!("DreamHost operation deadline reached");
    }
    thread::sleep(delay);
    Ok(())
}

impl DreamhostClient {
    pub fn new(api_key: &str) -> Result<Self> {
        Self::with_base(
            api_key,
            Url::parse("https://api.dreamhost.com/")?,
            Policy::default(),
        )
    }

    fn with_base(api_key: &str, base: Url, policy: Policy) -> Result<Self> {
        if api_key.is_empty() || api_key.chars().any(char::is_whitespace) {
            bail!("Missing or invalid DreamHost API key");
        }
        let mut auth = HeaderValue::from_str(&format!("Bearer {api_key}"))
            .map_err(|_| anyhow!("Invalid DreamHost API key header"))?;
        auth.set_sensitive(true);
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .user_agent(concat!("dreamhost-ddns/", env!("CARGO_PKG_VERSION")))
            .timeout(policy.request_timeout)
            .build()?;
        Ok(Self {
            client,
            auth,
            base,
            policy,
        })
    }

    fn endpoint(&self, segments: &[&str]) -> Result<Url> {
        let mut url = self.base.clone();
        url.path_segments_mut()
            .map_err(|_| anyhow!("Invalid DreamHost base URL"))?
            .clear()
            .extend(segments.iter().copied());
        Ok(url)
    }

    fn dns_url(&self, zone: &str) -> Result<Url> {
        if zone.is_empty()
            || zone
                .chars()
                .any(|c| c.is_whitespace() || matches!(c, '/' | '\\' | '?' | '#' | '%'))
            || zone == "."
            || zone == ".."
        {
            bail!("Invalid DNS zone");
        }
        self.endpoint(&["v1", "dns", zone])
    }

    fn deadline(&self) -> Instant {
        Instant::now() + self.policy.operation_timeout
    }

    fn request<T: DeserializeOwned>(
        &self,
        method: Method,
        url: Url,
        body: Option<&serde_json::Value>,
        key: Option<&str>,
        expected: StatusCode,
        deadline: Instant,
    ) -> Result<T> {
        for attempt in 0..self.policy.attempts {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                bail!("DreamHost operation deadline reached");
            }
            let mut request = self
                .client
                .request(method.clone(), url.clone())
                .header(AUTHORIZATION, self.auth.clone())
                .header(ACCEPT, "application/json")
                .timeout(remaining.min(self.policy.request_timeout));
            if let Some(payload) = body {
                request = request.json(payload);
            }
            if let Some(value) = key {
                request = request.header("Idempotency-Key", value);
            }
            let can_retry = attempt + 1 < self.policy.attempts;
            let delay = self.policy.retry_base * (1 << attempt)
                + Duration::from_millis(rand::random::<u64>() % 250);
            let response = match request.send() {
                Ok(response) => response,
                Err(error)
                    if can_retry
                        && (error.is_timeout() || error.is_connect() || error.is_request()) =>
                {
                    sleep_before(deadline, delay)?;
                    continue;
                }
                Err(_) => bail!("DreamHost {method} transport failed; outcome may be unknown"),
            };
            let status = response.status();
            if status == expected {
                return response.json().map_err(|_| anyhow!("DreamHost {method} returned invalid JSON or schema; outcome may be unknown"));
            }
            let retry_after = response
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
                .map(Duration::from_secs);
            let correlation = response
                .headers()
                .get("Correlation-ID")
                .and_then(|v| v.to_str().ok())
                .and_then(correlation_id)
                .unwrap_or("unavailable")
                .to_owned();
            let error: serde_json::Value = response.json().unwrap_or_default();
            let raw_code = error
                .get("code")
                .or_else(|| error.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            let code = safe_code(raw_code);
            let retryable = matches!(status.as_u16(), 429 | 500 | 503)
                || (status == StatusCode::CONFLICT
                    && code == "idempotency_key_in_progress"
                    && key.is_some());
            if retryable && can_retry {
                sleep_before(deadline, retry_after.unwrap_or_default().max(delay))?;
                continue;
            }
            return Err(ApiError {
                status: status.as_u16(),
                code,
                correlation_id: correlation,
            }
            .into());
        }
        bail!("DreamHost retry budget exhausted")
    }

    pub fn identity(&self) -> Result<Identity> {
        self.request(
            Method::GET,
            self.endpoint(&["v1", "me"])?,
            None,
            None,
            StatusCode::OK,
            self.deadline(),
        )
    }

    pub fn list_records(&self, zone: &str) -> Result<Vec<DnsRecord>> {
        let result: Records = self.request(
            Method::GET,
            self.dns_url(zone)?,
            None,
            None,
            StatusCode::OK,
            self.deadline(),
        )?;
        Ok(result.data)
    }

    pub fn create_ip(&self, zone: &str, name: &str, ip: IpAddr) -> Result<Task> {
        validate_name(name)?;
        let body = json!({"records": [{"name": name, "type": RecordType::for_ip(ip), "fields": {"ip": ip.to_string()}}]});
        self.submit(Method::POST, zone, &body)
    }

    pub fn update_ip(&self, zone: &str, current: &DnsRecord, ip: IpAddr) -> Result<Task> {
        validate_name(&current.name)?;
        if current.is_protected {
            bail!("Refusing to modify a protected DNS record");
        }
        let old_ip = current.ip()?;
        if RecordType::for_ip(old_ip) != RecordType::for_ip(ip) {
            bail!("Cannot change DNS record type");
        }
        if current.value.is_empty() {
            bail!("Missing canonical DNS record value");
        }
        let expected_domain = if current.name == "@" {
            zone.trim_end_matches('.').to_owned()
        } else {
            format!("{}.{}", current.name, zone.trim_end_matches('.'))
        };
        if !current
            .domain
            .trim_end_matches('.')
            .eq_ignore_ascii_case(&expected_domain)
        {
            bail!("DNS record is outside the requested zone or name does not match");
        }
        let body = json!({"currentRecord": {"name": current.name, "type": current.record_type, "value": current.value},
            "newRecord": {"name": current.name, "type": RecordType::for_ip(ip), "fields": {"ip": ip.to_string()}}});
        self.submit(Method::PUT, zone, &body)
    }

    fn submit(&self, method: Method, zone: &str, body: &serde_json::Value) -> Result<Task> {
        let key = idempotency_key();
        let task: Task = self.request(
            method,
            self.dns_url(zone)?,
            Some(body),
            Some(&key),
            StatusCode::ACCEPTED,
            self.deadline(),
        )?;
        if !valid_task_id(&task.task_id) {
            bail!("DreamHost returned an invalid task identifier; mutation outcome unknown");
        }
        Ok(task)
    }

    pub fn wait_for_task(&self, mut task: Task) -> Result<Task> {
        if !valid_task_id(&task.task_id) {
            bail!("Invalid DreamHost task identifier");
        }
        let id = task.task_id.clone();
        let deadline = self.deadline();
        loop {
            match task.status.as_str() {
                "success" => return Ok(task),
                "scheduled" => {}
                "failure" | "died" | "killed" | "canceled" => {
                    bail!("DreamHost task {id} ended with status {}", task.status)
                }
                _ => bail!("DreamHost task {id} returned an unknown status; outcome not confirmed"),
            }
            sleep_before(deadline, self.policy.poll_interval)
                .with_context(|| format!("DreamHost task {id} not confirmed"))?;
            task = self
                .request(
                    Method::GET,
                    self.endpoint(&["v1", "tasks", &id])?,
                    None,
                    None,
                    StatusCode::OK,
                    deadline,
                )
                .with_context(|| format!("DreamHost task {id} not confirmed"))?;
            if task.task_id != id {
                bail!("DreamHost returned a mismatched task identifier");
            }
        }
    }
}

fn validate_name(name: &str) -> Result<()> {
    if name == "@" {
        return Ok(());
    }
    if name.is_empty()
        || name.len() > 255
        || name.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'*'))
        })
    {
        bail!("Invalid relative DNS record name");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use httpmock::prelude::{MockServer, GET, POST, PUT};

    fn setup(server: &MockServer) -> DreamhostClient {
        DreamhostClient::with_base(
            "fake-test-key",
            Url::parse(&server.url("/")).unwrap(),
            Policy {
                request_timeout: Duration::from_secs(2),
                operation_timeout: Duration::from_secs(3),
                poll_interval: Duration::ZERO,
                retry_base: Duration::ZERO,
                attempts: 2,
            },
        )
        .unwrap()
    }

    fn record() -> DnsRecord {
        serde_json::from_value(json!({"name":"home", "domain":"home.example.com", "type":"AAAA", "value":"2001:0db8:0000:0000:0000:0000:0000:0001", "fields":{"ip":"2001:db8::1"}, "isProtected":false, "managedBy":null})).unwrap()
    }

    fn task(status: &str) -> serde_json::Value {
        json!({"taskId":"928144", "status":status})
    }

    #[test]
    fn identity_permissions_and_bearer() {
        let server = MockServer::start();
        let m = server.mock(|when, then| {
            when.method(GET)
                .path("/v1/me")
                .header("authorization", "Bearer fake-test-key");
            then.status(200).json_body(
                json!({"apiKey":{"name":"fixture","permissions":["dns:read","dns:write"]}}),
            );
        });
        assert!(setup(&server).identity().unwrap().has_dns_permissions());
        m.assert();
    }

    #[test]
    fn parses_records_and_preserves_canonical_value() {
        let server = MockServer::start();
        let m = server.mock(|when, then| {
            when.method(GET).path("/v1/dns/example.com").header("authorization", "Bearer fake-test-key");
            then.status(200).json_body(json!({"data":[{"name":"home","domain":"home.example.com","type":"AAAA","value":"2001:0db8:0000:0000:0000:0000:0000:0001","fields":{"ip":"2001:db8::1"},"isProtected":false,"managedBy":null}]}));
        });
        let records = setup(&server).list_records("example.com").unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].value, record().value);
        assert_eq!(
            records[0].ip().unwrap(),
            "2001:db8::1".parse::<IpAddr>().unwrap()
        );
        m.assert();
    }

    #[test]
    fn creates_apex_and_polls_task() {
        let server = MockServer::start();
        let create = server.mock(|when, then| {
            when.method(POST)
                .path("/v1/dns/example.com")
                .header("authorization", "Bearer fake-test-key")
                .json_body(
                    json!({"records":[{"name":"@","type":"A","fields":{"ip":"192.0.2.20"}}]}),
                );
            then.status(202).json_body(task("scheduled"));
        });
        let poll = server.mock(|when, then| {
            when.method(GET).path("/v1/tasks/928144");
            then.status(200).json_body(task("success"));
        });
        let dh = setup(&server);
        let accepted = dh
            .create_ip("example.com", "@", "192.0.2.20".parse().unwrap())
            .unwrap();
        assert_eq!(accepted.status, "scheduled");
        assert_eq!(dh.wait_for_task(accepted).unwrap().status, "success");
        create.assert();
        poll.assert();
    }

    #[test]
    fn put_uses_exact_canonical_value() {
        let server = MockServer::start();
        let m = server.mock(|when, then| {
            when.method(PUT).path("/v1/dns/example.com").header("authorization", "Bearer fake-test-key")
                .json_body(json!({"currentRecord":{"name":"home","type":"AAAA","value":record().value},"newRecord":{"name":"home","type":"AAAA","fields":{"ip":"2001:db8::2"}}}));
            then.status(202).json_body(task("scheduled"));
        });
        let result = setup(&server)
            .update_ip("example.com", &record(), "2001:db8::2".parse().unwrap())
            .unwrap();
        assert_eq!(result.task_id, "928144");
        m.assert();
    }

    #[test]
    fn protected_wrong_zone_and_wrong_family_refused() {
        let server = MockServer::start();
        let m = server.mock(|when, then| {
            when.method(PUT);
            then.status(500);
        });
        let dh = setup(&server);
        let mut current = record();
        let ip = "2001:db8::2".parse().unwrap();
        current.is_protected = true;
        assert!(dh.update_ip("example.com", &current, ip).is_err());
        current.is_protected = false;
        assert!(dh.update_ip("other.example", &current, ip).is_err());
        assert!(dh
            .update_ip("example.com", &current, "192.0.2.2".parse().unwrap())
            .is_err());
        m.assert_calls(0);
    }

    #[test]
    fn retries_identical_write_with_same_key() {
        let server = MockServer::start();
        let key = idempotency_key();
        let m = server.mock(|when, then| {
            when.method(POST)
                .path("/v1/dns/example.com")
                .header("idempotency-key", key.as_str())
                .json_body(json!({"records":[]}));
            then.status(409)
                .json_body(json!({"code":"idempotency_key_in_progress"}));
        });
        let dh = setup(&server);
        let result: Result<Task> = dh.request(
            Method::POST,
            dh.dns_url("example.com").unwrap(),
            Some(&json!({"records":[]})),
            Some(&key),
            StatusCode::ACCEPTED,
            dh.deadline(),
        );
        assert!(result.is_err());
        m.assert_calls(2);
        assert_eq!(&key[14..15], "4");
        assert!(matches!(&key[19..20], "8" | "9" | "a" | "b"));
    }

    #[test]
    fn unauthorized_is_not_retried_and_secret_not_in_error() {
        let server = MockServer::start();
        let m = server.mock(|when, then| {
            when.method(GET).path("/v1/me");
            then.status(401)
                .json_body(json!({"code":"fake-test-key","message":"Bearer fake-test-key"}));
        });
        let err = setup(&server).identity().unwrap_err().to_string();
        assert!(err.contains("401"));
        assert!(!err.contains("fake-test-key"));
        m.assert_calls(1);
    }

    #[test]
    fn rate_limit_respects_deadline() {
        let server = MockServer::start();
        let m = server.mock(|when, then| {
            when.method(GET).path("/v1/me");
            then.status(429)
                .header("Retry-After", "60")
                .json_body(json!({"code":"rate_limit_exceeded"}));
        });
        assert!(setup(&server).identity().is_err());
        m.assert_calls(1);
    }

    #[test]
    fn terminal_failure_and_unknown_status_are_not_success() {
        let server = MockServer::start();
        let dh = setup(&server);
        for status in ["failure", "died", "killed", "canceled", "unrecognized"] {
            assert!(dh
                .wait_for_task(Task {
                    task_id: "928144".into(),
                    status: status.into()
                })
                .is_err());
        }
        assert!(dh
            .wait_for_task(Task {
                task_id: "../secret".into(),
                status: "scheduled".into()
            })
            .is_err());
    }

    #[test]
    fn task_timeout_is_not_success() {
        let server = MockServer::start();
        let mut dh = setup(&server);
        dh.policy.operation_timeout = Duration::from_millis(20);
        dh.policy.poll_interval = Duration::from_secs(1);
        assert!(dh
            .wait_for_task(Task {
                task_id: "928144".into(),
                status: "scheduled".into()
            })
            .is_err());
    }

    #[test]
    fn task_id_is_opaque_and_validated() {
        assert!(valid_task_id("9223372036854775807"));
        for id in ["", "0", "01", "9223372036854775808", "a", "1/2"] {
            assert!(!valid_task_id(id));
        }
    }

    #[test]
    fn missing_zone_is_not_an_empty_record_list() {
        let server = MockServer::start();
        let m = server.mock(|when, then| {
            when.method(GET).path("/v1/dns/example.com");
            then.status(404)
                .json_body(json!({"code":"domain_not_found"}));
        });
        let err = setup(&server).list_records("example.com").unwrap_err();
        let api = err.downcast_ref::<ApiError>().unwrap();
        assert_eq!(api.status, 404);
        assert_eq!(api.code, "domain_not_found");
        m.assert_calls(1);
    }
}

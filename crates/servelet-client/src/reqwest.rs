use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use servelet_core::{header, parse_uri, Error, HeaderMap, HeaderName, HeaderValue, IntoHeaderName, Method, Response, Result, Uri};

use crate::pool::{connect, connect_fresh};
use crate::send::{send_request, send_request_streaming, StreamingResponse};

/// Non-cryptographic multipart boundary mixer from transport (see docs/EXTENSIONS.md §5).
fn splitmix64(x: u64) -> u64 {
    let x = x.wrapping_add(0x9E3779B97F4A7C15);
    let z = (x ^ (x >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
    let z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
    z ^ (z >> 31)
}

/// Retry transport failures. HTTP responses, including 5xx, end the retry loop.
#[derive(Clone, Copy, Debug)]
pub struct RetryPolicy {
    pub max_attempts: usize,
    pub backoff: Duration,
}

impl RetryPolicy {
    pub fn new(max_attempts: usize, backoff: Duration) -> Self {
        RetryPolicy { max_attempts: max_attempts.max(1), backoff }
    }
}

/// Cookie attributes for one exact domain. Max-Age takes precedence over Expires.
/// Domain-based inheritance is unsupported.
#[derive(Clone, Debug)]
pub struct StoredCookie {
    value: String,
    path: String,
    expires_at: Option<SystemTime>,
    secure: bool,
    // Retain HttpOnly even though this client has no scripting layer.
    #[allow(dead_code)]
    http_only: bool,
}

impl StoredCookie {
    pub fn is_expired(&self) -> bool {
        self.expires_at.is_some_and(|t| SystemTime::now() > t)
    }
}

/// Match a cookie path at a slash boundary (RFC 6265 §5.1.4).
pub fn cookie_path_matches(cookie_path: &str, request_path: &str) -> bool {
    request_path.strip_prefix(cookie_path).is_some_and(|rest| {
        rest.is_empty() || cookie_path.ends_with('/') || rest.starts_with('/')
    })
}

/// Parse an IMF-fixdate cookie expiry, clamping pre-epoch dates to the Unix epoch.
pub fn parse_http_date(s: &str) -> Option<SystemTime> {
    let mut parts = s.trim().split_once(", ")?.1.split_whitespace();
    let day = parts.next()?.parse().ok()?;
    let name = parts.next()?;
    let month = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec"
        .split_whitespace()
        .position(|m| m == name)? as u64 + 1;
    let year: u64 = parts.next()?.parse().ok()?;
    let mut time_parts = parts.next()?.split(':');
    let hour: u64 = time_parts.next()?.parse().ok()?;
    let min: u64 = time_parts.next()?.parse().ok()?;
    let sec: u64 = time_parts.next()?.parse().ok()?;

    let secs = epoch_seconds(year, month, day, hour, min, sec);
    Some(UNIX_EPOCH + Duration::from_secs(secs.max(0) as u64))
}

/// Parse an RFC 3339 timestamp with optional fractional seconds into epoch milliseconds.
pub fn parse_rfc3339(s: &str) -> Option<i64> {
    let s = s.trim();
    let (date, rest) = s.split_once('T')?;
    let mut date_parts = date.split('-');
    let year: u64 = date_parts.next()?.parse().ok()?;
    let month: u64 = date_parts.next()?.parse().ok()?;
    let day: u64 = date_parts.next()?.parse().ok()?;

    // Split off the trailing offset (`Z`, or `+HH:MM`/`-HH:MM`) from the time-of-day. RFC 3339
    // never puts `+`/`-` anywhere else in the time-of-day, so the LAST one is always the offset.
    let (time_part, offset_secs) = if let Some(t) = rest.strip_suffix('Z') {
        (t, 0i64)
    } else if let Some(idx) = rest.rfind(['+', '-']) {
        let (t, off) = rest.split_at(idx);
        let sign = if off.starts_with('-') { -1i64 } else { 1i64 };
        let mut off_parts = off[1..].split(':');
        let oh: i64 = off_parts.next()?.parse().ok()?;
        let om: i64 = off_parts.next()?.parse().ok()?;
        (t, sign * (oh * 3600 + om * 60))
    } else {
        (rest, 0i64)
    };

    let mut time_parts = time_part.split(':');
    let hour: u64 = time_parts.next()?.parse().ok()?;
    let min: u64 = time_parts.next()?.parse().ok()?;
    let sec_field = time_parts.next()?;
    let (sec_str, ms) = match sec_field.split_once('.') {
        Some((s, frac)) => {
            let frac3 = format!("{:0<3}", &frac[..frac.len().min(3)]);
            (s, frac3.parse::<i64>().unwrap_or(0))
        }
        None => (sec_field, 0),
    };
    let sec: u64 = sec_str.parse().ok()?;

    let local_secs = epoch_seconds(year, month, day, hour, min, sec);
    Some((local_secs - offset_secs) * 1000 + ms)
}

// Howard Hinnant's days_from_civil, followed by the time of day.
fn epoch_seconds(y: u64, m: u64, d: u64, hour: u64, min: u64, sec: u64) -> i64 {
    let y = y as i64 - if m <= 2 { 1 } else { 0 };
    let era = (if y >= 0 { y } else { y - 399 }) / 400;
    let yoe = (y - era * 400) as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146097 + doe as i64 - 719468;
    days * 86400 + (hour * 3600 + min * 60 + sec) as i64
}

/// Store cookies by exact domain and name, applying expiry, path and Secure on replay.
#[derive(Debug, Default)]
pub struct CookieJar {
    by_domain: wirefold::Table<String, std::collections::HashMap<String, StoredCookie>>,
}

impl CookieJar {
    /// Store one Set-Cookie field. Explicit expiry deletes the cookie.
    pub fn store(&mut self, domain: &str, set_cookie: &str) {
        let mut segments = set_cookie.split(';');
        let Some((name, value)) = segments.next().and_then(|s| s.split_once('=')) else {
            return;
        };
        let mut cookie = StoredCookie {
            value: value.trim().to_string(),
            path: "/".to_string(),
            expires_at: None,
            secure: false,
            http_only: false,
        };
        let mut max_age: Option<i64> = None;
        for attr in segments {
            let mut parts = attr.splitn(2, '=').map(str::trim);
            let key = parts.next().unwrap_or_default().to_ascii_lowercase();
            match (key.as_str(), parts.next()) {
                ("path", Some(path)) => cookie.path = path.to_string(),
                ("expires", Some(date)) => cookie.expires_at = parse_http_date(date),
                ("max-age", value) => max_age = value.and_then(|v| v.parse().ok()),
                ("secure", _) => cookie.secure = true,
                ("httponly", _) => cookie.http_only = true,
                _ => {}
            }
        }

        // Max-Age takes precedence over Expires (RFC 6265 §5.3) once both are present.
        if let Some(secs) = max_age {
            cookie.expires_at = Some(if secs <= 0 {
                UNIX_EPOCH
            } else {
                SystemTime::now() + Duration::from_secs(secs as u64)
            });
        }

        let domain = domain.to_string();
        let mut cookies = self.by_domain.get(&domain).cloned().unwrap_or_default();
        if cookie.expires_at.is_some_and(|t| t <= SystemTime::now()) {
            cookies.remove(name.trim());
        } else {
            cookies.insert(name.trim().to_string(), cookie);
        }
        self.by_domain.put(domain, cookies);
    }

    /// Build the Cookie header for the given domain, path and transport.
    pub fn header_for(&self, domain: &str, request_path: &str, is_secure_request: bool) -> Option<String> {
        let map = self.by_domain.get(&domain.to_string())?;
        let mut pairs: Vec<_> = map.iter()
            .filter(|(_, c)| !c.is_expired() && (!c.secure || is_secure_request))
            .filter(|(_, c)| cookie_path_matches(&c.path, request_path))
            .collect();
        if pairs.is_empty() {
            return None;
        }
        pairs.sort_by_key(|(k, _)| k.as_str());
        Some(pairs.iter().map(|(k, c)| format!("{k}={}", c.value)).collect::<Vec<_>>().join("; "))
    }
}

struct ClientInner {
    cookies: std::sync::Mutex<CookieJar>,
    resolve_overrides: std::collections::HashMap<String, std::net::SocketAddr>,
    follow_redirects: bool,
    max_redirects: usize,
    retry: Option<RetryPolicy>,
    max_response_bytes: usize,
}

impl Default for ClientInner {
    fn default() -> Self {
        ClientInner {
            cookies: std::sync::Mutex::new(CookieJar::default()),
            resolve_overrides: std::collections::HashMap::new(),
            follow_redirects: true,
            max_redirects: 10,
            retry: None,
            // Bound all response framing modes, including streams with no declared length.
            max_response_bytes: 64 * 1024 * 1024,
        }
    }
}

/// One multipart form field with optional filename and media type.
pub struct Part {
    filename: Option<String>,
    content_type: Option<String>,
    body: Vec<u8>,
}

impl Part {
    pub fn text(value: impl Into<String>) -> Self {
        Self::bytes(value.into().into_bytes())
    }

    pub fn bytes(body: Vec<u8>) -> Self {
        Part { filename: None, content_type: None, body }
    }

    pub fn file_name(mut self, name: impl Into<String>) -> Self {
        self.filename = Some(name.into());
        self
    }

    pub fn mime(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = Some(content_type.into());
        self
    }
}

/// A multipart body builder that generates a boundary and encodes each part's headers.
pub struct Form {
    parts: Vec<(String, Part)>,
    boundary: String,
}

impl Form {
    pub fn new() -> Self {
        // A boundary just needs to be unlikely to collide with the body content -- 32 hex
        // chars from two splitmix64 draws seeded off the clock is plenty; no uuid dependency.
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let a = splitmix64(now);
        let b = splitmix64(a ^ 0x5DEECE66D);
        Form { parts: Vec::new(), boundary: format!("servelet-{a:016x}{b:016x}") }
    }

    pub fn part(mut self, name: impl Into<String>, part: Part) -> Self {
        self.parts.push((name.into(), part));
        self
    }

    pub fn text(self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.part(name, Part::text(value.into()))
    }

    /// Encode to `(Content-Type header value, body bytes)`.
    fn encode(&self) -> (String, Vec<u8>) {
        let mut body = Vec::new();
        for (name, part) in &self.parts {
            body.extend_from_slice(format!("--{}\r\n", self.boundary).as_bytes());
            // Quote user-controlled names and filenames so they cannot split a header.
            let quote = |value: &str| -> String {
                value
                    .replace('%', "%25")
                    .replace('"', "%22")
                    .replace('\r', "%0D")
                    .replace('\n', "%0A")
            };
            let mut disposition = format!("Content-Disposition: form-data; name=\"{}\"", quote(name));
            if let Some(filename) = &part.filename {
                disposition.push_str(&format!("; filename=\"{}\"", quote(filename)));
            }
            body.extend_from_slice(format!("{disposition}\r\n").as_bytes());
            if let Some(ct) = &part.content_type {
                // Same rule for the media type: it is written as a header value, so it must
                // be one. An invalid one is a caller error, refused rather than injected.
                let ct = HeaderValue::from_bytes(ct.as_bytes())
                    .expect("a multipart part's content type must be a legal header value");
                body.extend_from_slice(b"Content-Type: ");
                body.extend_from_slice(ct.as_bytes());
                body.extend_from_slice(b"\r\n");
            }
            body.extend_from_slice(b"\r\n");
            body.extend_from_slice(&part.body);
            body.extend_from_slice(b"\r\n");
        }
        body.extend_from_slice(format!("--{}--\r\n", self.boundary).as_bytes());
        (format!("multipart/form-data; boundary={}", self.boundary), body)
    }
}

impl Default for Form {
    fn default() -> Self {
        Form::new()
    }
}

pub struct RequestBuilder {
    method: Method,
    uri: Result<Uri>,
    headers: HeaderMap,
    body: Option<Vec<u8>>,
    client: Client,
    retry_override: Option<RetryPolicy>,
}

impl RequestBuilder {
    pub fn header(mut self, name: impl IntoHeaderName, value: impl Into<HeaderValue>) -> Self {
        self.headers.insert(name, value);
        self
    }

    /// Set headers from a `HeaderMap` — reqwest's `RequestBuilder::headers`, merging onto any
    /// already set (multi-value headers append, `HeaderMap::append` semantics).
    pub fn headers(mut self, headers: &HeaderMap) -> Self {
        for (name, value) in headers.iter() {
            // The source is a HeaderMap, so every name in it already passed HeaderName's
            // validation; the expect cannot fire for an entry this type produced.
            let name = HeaderName::try_from(name).expect("a HeaderMap entry carries a validated name");
            self.headers.append(name, value.clone());
        }
        self
    }

    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = Some(body.into());
        self
    }

    pub fn body_bytes(self, body: Vec<u8>) -> Self {
        self.body(body)
    }

    /// Encode the form and set its Content-Type with the matching boundary.
    pub fn multipart(self, form: Form) -> Self {
        let (content_type, body) = form.encode();
        let content_type = HeaderValue::from_bytes(content_type)
            .expect("a multipart content type is a legal header value");
        self.header(header::CONTENT_TYPE, content_type).body(body)
    }

    /// Override this request's retry policy (defaults to the client's, if any).
    pub fn retry(mut self, policy: RetryPolicy) -> Self {
        self.retry_override = Some(policy);
        self
    }

    pub async fn send(self) -> Result<Response> {
        let uri = self.uri?;
        let policy = self.retry_override.or(self.client.inner.retry)
            .unwrap_or_else(|| RetryPolicy::new(1, Duration::ZERO));
        let mut last_err = None;
        for attempt in 0..policy.max_attempts {
            if attempt > 0 {
                tokio::time::sleep(policy.backoff).await;
            }
            match send_with_redirects(
                &self.client,
                self.method.clone(),
                uri.clone(),
                self.headers.clone(),
                self.body.clone(),
            ).await {
                Ok(response) => return Ok(response),
                Err(error) => last_err = Some(error),
            }
        }
        Err(last_err.expect("attempts >= 1, so the loop ran at least once"))
    }

    /// Stream one response without redirects, retries or cookie storage.
    pub async fn send_streaming(self) -> Result<StreamingResponse> {
        let uri = self.uri?;
        let max = self.client.inner.max_response_bytes;
        let (stream, _was_pooled) = connect(&uri, &self.client.inner.resolve_overrides).await?;
        send_request_streaming(stream, self.method, &uri, self.headers, self.body, max).await
    }
}

/// One logical request, following redirects (bounded) and threading the client's cookie jar —
/// what `RequestBuilder::send`'s retry loop calls per attempt.
async fn send_with_redirects(
    client: &Client,
    mut method: Method,
    mut uri: Uri,
    mut headers: HeaderMap,
    mut body: Option<Vec<u8>>,
) -> Result<Response> {
    let max = client.inner.max_response_bytes;
    for _ in 0..=client.inner.max_redirects {
        if let Some(domain) = uri.host() {
            let is_secure = uri.scheme_str() == Some("https");
            if let Some(cookie_header) = client.inner.cookies.lock().unwrap().header_for(domain, uri.path(), is_secure) {
                let cookie_header = HeaderValue::from_bytes(cookie_header)
                    .expect("a cookie jar serializes to a legal header value");
                headers.insert(header::COOKIE, cookie_header);
            }
        }

        let resolve = &client.inner.resolve_overrides;
        let (stream, was_pooled) = connect(&uri, resolve).await?;
        let send = |stream| {
            send_request(stream, method.clone(), &uri, headers.clone(), body.clone(), max)
        };
        let resp = match send(stream).await {
            // An idle connection may be stale. Retry it once on a fresh socket.
            Err(_) if was_pooled => send(connect_fresh(&uri, resolve).await?).await?,
            result => result?,
        };

        if let Some(domain) = uri.host() {
            let mut jar = client.inner.cookies.lock().unwrap();
            for set_cookie in resp.headers().get_all(header::SET_COOKIE) {
                if let Ok(v) = set_cookie.to_str() {
                    jar.store(domain, v);
                }
            }
        }

        if !client.inner.follow_redirects || !resp.status().is_redirection() {
            return Ok(resp);
        }
        let Some(location) = resp.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()) else {
            return Ok(resp);
        };
        let next_uri = resolve_redirect_uri(&uri, location)?;
        // Strip authorization and cookies before crossing origins (CWE-201).
        if !same_origin(&uri, &next_uri) {
            headers = headers_without(
                headers,
                &[header::AUTHORIZATION, header::COOKIE, "proxy-authorization"],
            );
        }
        // 303 always becomes GET. Only POST changes on 301/302. Preserve 307/308.
        let status = resp.status().as_u16();
        if status == 303 || ((status == 301 || status == 302) && method == Method::POST) {
            method = Method::GET;
            body = None;
        }
        uri = next_uri;
    }
    Err(Error::Http(format!("too many redirects (> {})", client.inner.max_redirects)))
}

/// Compare scheme, case-insensitive host and effective port.
fn same_origin(a: &Uri, b: &Uri) -> bool {
    let default_port = if a.scheme_str() == Some("https") { 443 } else { 80 };
    a.scheme_str() == b.scheme_str()
        && a.host().map(str::to_ascii_lowercase) == b.host().map(str::to_ascii_lowercase)
        && a.port_u16().unwrap_or(default_port) == b.port_u16().unwrap_or(default_port)
}

fn headers_without(mut headers: HeaderMap, drop: &[&str]) -> HeaderMap {
    for name in drop {
        headers.remove(name);
    }
    headers
}

fn resolve_redirect_uri(base: &Uri, location: &str) -> Result<Uri> {
    if location.starts_with("http://") || location.starts_with("https://") {
        return parse_uri(location);
    }
    let scheme = base.scheme_str().unwrap_or("http");
    let authority = crate::send::authority(base);
    let path = if location.starts_with('/') { location.to_string() } else { format!("/{location}") };
    parse_uri(&format!("{scheme}://{authority}{path}"))
}

#[derive(Clone, Default)]
pub struct Client {
    inner: Arc<ClientInner>,
}

impl Client {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn builder() -> ClientBuilder {
        ClientBuilder(ClientInner::default())
    }

    pub fn get(&self, url: impl AsRef<str>) -> RequestBuilder {
        self.request(Method::GET, url)
    }

    pub fn post(&self, url: impl AsRef<str>) -> RequestBuilder {
        self.request(Method::POST, url)
    }

    pub fn put(&self, url: impl AsRef<str>) -> RequestBuilder {
        self.request(Method::PUT, url)
    }

    pub fn delete(&self, url: impl AsRef<str>) -> RequestBuilder {
        self.request(Method::DELETE, url)
    }

    pub fn patch(&self, url: impl AsRef<str>) -> RequestBuilder {
        self.request(Method::PATCH, url)
    }

    pub fn head(&self, url: impl AsRef<str>) -> RequestBuilder {
        self.request(Method::HEAD, url)
    }

    pub fn request(&self, method: Method, url: impl AsRef<str>) -> RequestBuilder {
        RequestBuilder {
            method,
            uri: parse_uri(url.as_ref()),
            headers: HeaderMap::new(),
            body: None,
            client: self.clone(),
            retry_override: None,
        }
    }
}

/// Opaque debug — `reqwest::Client`'s own `Debug` prints nothing about the pool either.
impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Client(..)")
    }
}

pub struct ClientBuilder(ClientInner);

impl ClientBuilder {
    /// Redirect the DNS resolution of `host` to a fixed address — reqwest's `.resolve()`. The
    /// TLS SNI identity still uses the ORIGINAL hostname; only the socket address changes.
    pub fn resolve(mut self, host: impl Into<String>, addr: std::net::SocketAddr) -> Self {
        self.0.resolve_overrides.insert(host.into(), addr);
        self
    }

    pub fn redirect(mut self, follow: bool) -> Self {
        self.0.follow_redirects = follow;
        self
    }

    pub fn max_redirects(mut self, n: usize) -> Self {
        self.0.max_redirects = n;
        self
    }

    pub fn retry(mut self, policy: RetryPolicy) -> Self {
        self.0.retry = Some(policy);
        self
    }

    /// The most response-body bytes one request may read (default 64 MiB). Every framing -
    /// Content-Length, chunked, read-until-EOF and the streaming path - is held to it.
    pub fn max_response_bytes(mut self, n: usize) -> Self {
        self.0.max_response_bytes = n;
        self
    }

    pub fn build(self) -> Client {
        Client { inner: Arc::new(self.0) }
    }
}

pub async fn get(url: impl AsRef<str>) -> Result<Response> {
    Client::new().get(url).send().await
}

pub async fn post(url: impl AsRef<str>) -> Result<Response> {
    Client::new().post(url).send().await
}

#[cfg(test)]
mod hardening_tests {
    //! The two client-side fixes that are pure functions, tested without a socket. The
    //! network-shaped ones (trailer consumption, body limits, the redirect itself) are in
    //! `tests/hardening.rs`.
    use super::*;

    #[test]
    fn multipart_field_names_cannot_inject_a_header() {
        let form = Form::new().part(
            "a\"\r\nX-Injected: yes",
            Part::text("value").file_name("f\"\r\nY-Injected: yes"),
        );
        let (content_type, body) = form.encode();
        let text = String::from_utf8(body).unwrap();
        let head = text.split("\r\n\r\n").next().unwrap();
        assert!(
            !head.contains("\r\nX-Injected") && !head.contains("\r\nY-Injected"),
            "the part's header block was split: {head:?}"
        );
        assert!(
            head.contains("name=\"a%22%0D%0AX-Injected: yes\""),
            "the name is quoted: {head:?}"
        );
        assert!(head.contains("filename=\"f%22%0D%0AY-Injected: yes\""), "{head:?}");
        assert!(content_type.starts_with("multipart/form-data; boundary=servelet-"));
    }

    #[test]
    fn origins_compare_scheme_host_and_effective_port() {
        let a = parse_uri("http://example.com/x").unwrap();
        let b = parse_uri("http://example.com:80/y").unwrap();
        let c = parse_uri("http://other.example.com/y").unwrap();
        let d = parse_uri("https://example.com/y").unwrap();
        assert!(same_origin(&a, &b), "the default port is the same port");
        assert!(!same_origin(&a, &c));
        assert!(!same_origin(&a, &d), "a scheme change is a different origin");
    }

    #[test]
    fn headers_without_keeps_everything_else() {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer x"));
        headers.insert(header::COOKIE, HeaderValue::from_static("a=b"));
        headers.insert("x-other", HeaderValue::from_static("kept"));
        let kept = headers_without(headers, &[header::AUTHORIZATION, header::COOKIE]);
        assert!(kept.get(header::AUTHORIZATION).is_none());
        assert!(kept.get(header::COOKIE).is_none());
        assert_eq!(kept.get("x-other").unwrap().to_str().unwrap(), "kept");
    }
}

//! Minimal blocking HTTP client for the CLI's own network needs.
//!
//! One dependency-light client with the same rustls backend the runtime uses,
//! serving the release version check, the registry fast-path and the
//! signing-key registration; the compiler/runtime HTTP surface is a separate,
//! feature-gated concern.
//!
//! The agent never leaves this module: every call returns its body already
//! read through [`crate::remote_ingest::read_capped`], so no caller holds a
//! response body it could read without a ceiling. No `ureq` type leaves it
//! either — a failure is a [`Error`] — so this is the one file in the crate
//! that names the HTTP client, and every call takes this module's policy.

use std::time::Duration;

use crate::remote_ingest::{ByteBudget, CappedReadError, IngestSource, JSON_RESPONSE_MAX_BYTES};

/// Redirects followed before a call fails with a redirect error.
pub const MAX_REDIRECTS: u32 = 4;

/// The one agent every CLI HTTP call goes through.
///
/// HTTPS only (redirects included), Mozilla's root store through rustls, no
/// proxy read from the environment, at most [`MAX_REDIRECTS`] redirects with
/// the `Authorization` header never carried across one, and `timeout` bounding
/// the whole call from DNS lookup to the last body byte. A 4xx/5xx answer is
/// returned as a response, so each caller judges the status itself.
fn agent(timeout: Duration) -> ureq::Agent {
    agent_config(timeout).new_agent()
}

/// The configuration [`agent`] builds from.
fn agent_config(timeout: Duration) -> ureq::config::Config {
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .root_certs(ureq::tls::RootCerts::WebPki)
        .disable_verification(false)
        .build();
    ureq::Agent::config_builder()
        .https_only(true)
        .tls_config(tls)
        .proxy(None)
        .http_status_as_error(false)
        .max_redirects(MAX_REDIRECTS)
        .max_redirects_will_error(true)
        .redirect_auth_headers(ureq::config::RedirectAuthHeaders::Never)
        .timeout_global(Some(timeout))
        .build()
}

/// Why an HTTP call got no answer.
///
/// Each variant's text is fixed: it never repeats a URL, a header value, or a
/// token the call carried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The URL, or a redirect's target, is not `https://`.
    NotHttps,
    /// The URL could not be parsed into a request.
    BadRequest,
    /// The answer was a redirect past [`MAX_REDIRECTS`], or one the request
    /// body could not follow.
    Redirect,
    /// The call ran past its timeout.
    Timeout,
    /// The host name did not resolve.
    HostNotFound,
    /// The connection failed with this I/O error kind.
    Io(std::io::ErrorKind),
    /// The connection could not be made.
    Connection,
    /// The TLS handshake or certificate check failed.
    Tls,
    /// The server's answer was not well-formed HTTP.
    Protocol,
    /// An error status, for an agent that turns statuses into errors.
    Status(u16),
    /// Any other client failure.
    Other,
}

impl From<ureq::Error> for Error {
    fn from(error: ureq::Error) -> Self {
        match error {
            ureq::Error::RequireHttpsOnly(_) | ureq::Error::TlsRequired => Self::NotHttps,
            ureq::Error::BadUri(_) | ureq::Error::Http(_) | ureq::Error::BodyExceedsLimit(_) => {
                Self::BadRequest
            }
            ureq::Error::TooManyRedirects | ureq::Error::RedirectFailed => Self::Redirect,
            ureq::Error::Timeout(_) => Self::Timeout,
            ureq::Error::HostNotFound => Self::HostNotFound,
            ureq::Error::Io(io) => Self::Io(io.kind()),
            ureq::Error::ConnectionFailed
            | ureq::Error::ConnectProxyFailed(_)
            | ureq::Error::InvalidProxyUrl => Self::Connection,
            ureq::Error::Tls(_) | ureq::Error::Pem(_) | ureq::Error::Rustls(_) => Self::Tls,
            ureq::Error::Protocol(_)
            | ureq::Error::LargeResponseHeader(..)
            | ureq::Error::BodyStalled => Self::Protocol,
            ureq::Error::StatusCode(status) => Self::Status(status),
            // `ureq::Error` is non-exhaustive: a variant added upstream is
            // reported as a client failure, never as an answer.
            _ => Self::Other,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotHttps => f.write_str("the URL or a redirect is not https://"),
            Self::BadRequest => f.write_str("the request could not be built"),
            Self::Redirect => f.write_str("the answer redirected too often or unfollowably"),
            Self::Timeout => f.write_str("the call timed out"),
            Self::HostNotFound => f.write_str("the host name did not resolve"),
            Self::Io(kind) => write!(f, "the connection failed: {kind}"),
            Self::Connection => f.write_str("the connection could not be made"),
            Self::Tls => f.write_str("the TLS handshake or certificate check failed"),
            Self::Protocol => f.write_str("the server's answer was not well-formed HTTP"),
            Self::Status(status) => write!(f, "the server answered status {status}"),
            Self::Other => f.write_str("the HTTP client failed"),
        }
    }
}

impl std::error::Error for Error {}

/// An `https://` URL every call is made to: a host, a port from 1 to 65535
/// when one is written, and no userinfo, fragment, whitespace or control
/// character.
///
/// Built only by [`HttpsUrl::parse`], so a caller names a request target the
/// agent can connect to, never one it would refuse at request time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpsUrl(String);

/// Why a value is not an [`HttpsUrl`].
///
/// It carries no part of the value, which may hold a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlError {
    /// The value does not parse as a URL.
    Malformed,
    /// The value names no scheme, or one other than `https`.
    NotHttps,
    /// The value names no host.
    NoHost,
    /// The value carries userinfo (`user@`) before its host.
    Userinfo,
    /// The value writes a port that is not a number from 1 to 65535.
    BadPort,
    /// The value carries a fragment, whitespace, or a control character.
    ForbiddenChar,
}

impl HttpsUrl {
    /// Parse `value` as an [`HttpsUrl`].
    ///
    /// # Errors
    ///
    /// The [`UrlError`] naming the first part of `value` that is not one.
    pub fn parse(value: &str) -> Result<Self, UrlError> {
        if value
            .chars()
            .any(|c| c == '#' || c.is_whitespace() || c.is_control())
        {
            return Err(UrlError::ForbiddenChar);
        }
        let uri: ureq::http::Uri = value.parse().map_err(|_| UrlError::Malformed)?;
        if uri.scheme() != Some(&ureq::http::uri::Scheme::HTTPS) {
            return Err(UrlError::NotHttps);
        }
        let Some(authority) = uri.authority() else {
            return Err(UrlError::NoHost);
        };
        if authority.as_str().contains('@') {
            return Err(UrlError::Userinfo);
        }
        if authority.host().is_empty() {
            return Err(UrlError::NoHost);
        }
        // `Authority::port` drops a port it cannot read rather than refusing it.
        let port_written = authority.as_str() != authority.host();
        let port_valid = authority.port().is_some_and(|port| {
            port.as_str().bytes().all(|b| b.is_ascii_digit()) && port.as_u16() != 0
        });
        if port_written && !port_valid {
            return Err(UrlError::BadPort);
        }
        Ok(Self(value.to_owned()))
    }

    /// The URL as written.
    #[must_use]
    pub const fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl From<UrlError> for Error {
    fn from(fault: UrlError) -> Self {
        match fault {
            UrlError::NotHttps => Self::NotHttps,
            UrlError::Malformed
            | UrlError::NoHost
            | UrlError::Userinfo
            | UrlError::BadPort
            | UrlError::ForbiddenChar => Self::BadRequest,
        }
    }
}

/// An HTTP answer whose body was read whole under a byte ceiling.
#[derive(Debug)]
pub struct Answer {
    status: u16,
    body: Result<Vec<u8>, CappedReadError>,
}

impl Answer {
    /// Read `response`'s body through [`crate::remote_ingest::read_capped`]
    /// at `cap`, keeping its status.
    fn read(
        response: ureq::http::Response<ureq::Body>,
        cap: ByteBudget,
        source: IngestSource,
    ) -> Self {
        let status = response.status().as_u16();
        let body = response.into_body();
        let body = crate::remote_ingest::read_capped(body.into_reader(), cap, source);
        Self { status, body }
    }

    /// The answer's status code.
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        self.status
    }

    /// The body, or why it was not read whole within the ceiling.
    ///
    /// # Errors
    ///
    /// The [`CappedReadError`] of a body that failed mid-read or ran past the
    /// ceiling.
    pub fn body(&self) -> Result<&[u8], &CappedReadError> {
        self.body.as_deref()
    }
}

/// GET `url`, returning the response body as a string.
///
/// `None` on any failure (DNS, connect, TLS, non-2xx, timeout, oversized body):
/// a network error is never fatal here — the caller decides how to degrade.
#[must_use]
pub fn get(url: &HttpsUrl) -> Option<String> {
    get_with_accept(url, "application/vnd.github+json")
}

/// GET `url`, returning the response body as a string, requesting `accept` as
/// the `Accept` header.
///
/// The body is read through [`crate::remote_ingest::read_capped`] at
/// [`crate::remote_ingest::JSON_RESPONSE_MAX_BYTES`].
///
/// `None` on any failure (DNS, connect, TLS, non-2xx, a redirect off
/// `https://`, timeout, oversized body): a network error is never fatal here —
/// the caller decides how to degrade. The registry's static Pages read API serves
/// `application/json`, so the registry fetch passes that rather than the
/// GitHub API media type.
#[must_use]
pub fn get_with_accept(url: &HttpsUrl, accept: &str) -> Option<String> {
    get_resource(url, accept).into_body()
}

/// What a GET of one resource answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Got {
    /// A 2xx answer whose body was read whole as UTF-8 text.
    Body(String),
    /// The server answered 404: it holds no such resource.
    Absent,
    /// No usable answer: DNS, connect, TLS, a redirect off `https://`, the
    /// timeout, any other status, an oversized body, or a body that is not UTF-8.
    Failed,
}

impl Got {
    /// The body of a 2xx answer; `None` for an absent resource or a failure.
    #[must_use]
    pub fn into_body(self) -> Option<String> {
        match self {
            Self::Body(body) => Some(body),
            Self::Absent | Self::Failed => None,
        }
    }
}

/// GET `url` as [`get_with_accept`] does, keeping a 404 apart from a failure.
///
/// A caller that reports an absent resource differently from an unreachable
/// server reads the [`Got`]; one that only degrades reads [`get_with_accept`].
#[must_use]
pub fn get_resource(url: &HttpsUrl, accept: &str) -> Got {
    agent(Duration::from_secs(5))
        .get(url.as_str())
        .header("User-Agent", "ipe-cli")
        .header("Accept", accept)
        .call()
        .map_or(Got::Failed, resource_body)
}

/// The [`Got`] of `response`: its body when 2xx, [`Got::Absent`] for a 404.
fn resource_body(response: ureq::http::Response<ureq::Body>) -> Got {
    if response.status() == ureq::http::StatusCode::NOT_FOUND {
        return Got::Absent;
    }
    success_body(response).map_or(Got::Failed, Got::Body)
}

/// The body of a 2xx `response` as UTF-8 text; `None` for any other status,
/// an oversized body, or a body that is not UTF-8. The body of a refused
/// status is never read.
fn success_body(response: ureq::http::Response<ureq::Body>) -> Option<String> {
    if !response.status().is_success() {
        return None;
    }
    let answer = Answer::read(response, JSON_RESPONSE_MAX_BYTES, IngestSource::HttpGet);
    String::from_utf8(answer.body.ok()?).ok()
}

/// POST `body` to `url` with `headers`, under a `timeout` bounding the whole
/// call, reading the answer's body at
/// [`crate::remote_ingest::JSON_RESPONSE_MAX_BYTES`] as `source`.
///
/// Every status is returned as an [`Answer`]; the caller judges it.
///
/// # Errors
///
/// The [`Error`] of a call that got no HTTP answer: DNS, connect, TLS, a
/// redirect off `https://` or past [`MAX_REDIRECTS`], or the timeout.
pub fn post(
    url: &HttpsUrl,
    timeout: Duration,
    headers: &[(&str, &str)],
    body: &str,
    source: IngestSource,
) -> Result<Answer, Error> {
    let mut request = agent(timeout).post(url.as_str());
    for &(name, value) in headers {
        request = request.header(name, value);
    }
    let response = request.send(body)?;
    Ok(Answer::read(response, JSON_RESPONSE_MAX_BYTES, source))
}

/// An HTTP answer with `status` and `body`, as the agent hands it back.
///
/// Private to this module, so no client type reaches another file.
#[cfg(test)]
fn response(status: u16, body: &[u8]) -> ureq::http::Response<ureq::Body> {
    ureq::http::Response::builder()
        .status(status)
        .body(ureq::Body::builder().data(body.to_vec()))
        .expect("a well-formed response")
}

/// Answers built without a network, for the tests of this module's callers.
#[cfg(test)]
pub(crate) mod testing {
    use super::{Answer, ByteBudget, IngestSource};

    /// The [`Answer`] the agent hands back for `status` and `body`, its body
    /// read at `cap` as `source`.
    pub fn answer(status: u16, body: &[u8], cap: ByteBudget, source: IngestSource) -> Answer {
        Answer::read(super::response(status, body), cap, source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The libtest path of [`proxy_env_child`].
    const PROXY_ENV_CHILD: &str = "net::tests::proxy_env_child";

    #[test]
    fn agent_pins_its_policy() {
        let config = agent_config(Duration::from_secs(7));
        assert!(config.https_only());
        assert!(!config.http_status_as_error());
        assert_eq!(config.max_redirects(), MAX_REDIRECTS);
        assert!(config.max_redirects_will_error());
        assert!(matches!(
            config.redirect_auth_headers(),
            ureq::config::RedirectAuthHeaders::Never
        ));
        assert_eq!(config.timeouts().global, Some(Duration::from_secs(7)));
        assert!(matches!(
            config.tls_config().root_certs(),
            ureq::tls::RootCerts::WebPki
        ));
        assert!(!config.tls_config().disable_verification());
    }

    /// Run by [`a_proxy_in_the_environment_is_never_used`] with every proxy
    /// variable set: the environment names a proxy, yet the agent holds none.
    #[test]
    #[ignore = "run as a child with proxy variables set"]
    fn proxy_env_child() {
        assert!(
            ureq::Proxy::try_from_env().is_some(),
            "the child must see the proxy variables its parent set"
        );
        assert!(agent_config(Duration::from_secs(1)).proxy().is_none());
    }

    #[test]
    fn a_proxy_in_the_environment_is_never_used() {
        let exe = std::env::current_exe().expect("the test binary");
        let mut child = std::process::Command::new(exe);
        child.args(["--exact", PROXY_ENV_CHILD, "--ignored", "--test-threads=1"]);
        for var in [
            "ALL_PROXY",
            "all_proxy",
            "HTTPS_PROXY",
            "https_proxy",
            "HTTP_PROXY",
            "http_proxy",
        ] {
            child.env(var, "http://127.0.0.1:9");
        }
        let output = child.output().expect("run the child test");
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "child failed: {output:?}");
        assert!(
            stdout.contains(&format!("test {PROXY_ENV_CHILD} ... ok")),
            "the child must run its one test: {output:?}"
        );
    }

    #[test]
    fn only_a_success_status_yields_its_body() {
        assert_eq!(
            success_body(response(200, b"ok")).as_deref(),
            Some("ok"),
            "a 200 answer yields its body"
        );
        for status in [204, 299] {
            assert!(success_body(response(status, b"")).is_some(), "{status}");
        }
        for status in [100, 301, 302, 304, 400, 404, 500, 503] {
            assert_eq!(
                success_body(response(status, b"body")),
                None,
                "status {status} must be refused"
            );
        }
    }

    /// Only a 404 reads as absent; every other refused status is a failure, so
    /// an outage is never reported as a missing resource.
    #[test]
    fn a_404_is_absent_and_every_other_refusal_failed() {
        assert_eq!(
            resource_body(response(200, b"ok")),
            Got::Body("ok".to_owned())
        );
        assert_eq!(resource_body(response(404, b"gone")), Got::Absent);
        for status in [301, 400, 403, 410, 429, 500, 503] {
            assert_eq!(
                resource_body(response(status, b"body")),
                Got::Failed,
                "status {status} is a failure, not an absence"
            );
        }
        assert_eq!(resource_body(response(200, &[0xff, 0xfe])), Got::Failed);
    }

    #[test]
    fn a_success_body_that_is_not_utf8_is_refused() {
        assert_eq!(success_body(response(200, &[0xff, 0xfe])), None);
    }

    #[test]
    fn an_answer_keeps_its_status_and_capped_body() {
        let answer = Answer::read(
            response(422, b"{}"),
            JSON_RESPONSE_MAX_BYTES,
            IngestSource::GithubApi,
        );
        assert_eq!(answer.status_code(), 422);
        assert_eq!(answer.body().ok(), Some(&b"{}"[..]));
    }

    #[test]
    fn plain_http_is_refused_before_connecting() {
        let result = agent(Duration::from_secs(1))
            .get("http://127.0.0.1:9/")
            .call();
        assert!(
            matches!(result, Err(ureq::Error::RequireHttpsOnly(_))),
            "a non-HTTPS URL must be refused by the agent"
        );
        assert_eq!(
            HttpsUrl::parse("http://127.0.0.1:9/"),
            Err(UrlError::NotHttps)
        );
    }

    #[test]
    fn only_an_https_url_with_a_connectable_authority_parses() {
        for (value, fault) in [
            ("https://h:99999/", UrlError::BadPort),
            ("https://h:65536", UrlError::BadPort),
            ("https://h:0/", UrlError::BadPort),
            ("https://h:/", UrlError::BadPort),
            ("https://h:+1/", UrlError::BadPort),
            ("https://:443/", UrlError::NoHost),
            ("https://user:pw@h/", UrlError::Userinfo),
            ("https://user@h", UrlError::Userinfo),
            ("http://h/", UrlError::NotHttps),
            ("ftp://h/", UrlError::NotHttps),
            ("/path", UrlError::NotHttps),
            ("h/path", UrlError::Malformed),
            ("https:///path", UrlError::Malformed),
            ("https://h/a b", UrlError::ForbiddenChar),
            ("https://h/\r\nX: y", UrlError::ForbiddenChar),
            ("https://h/\u{1b}", UrlError::ForbiddenChar),
            ("https://h/#f", UrlError::ForbiddenChar),
            ("https://h\u{a0}/", UrlError::ForbiddenChar),
            ("https://h\u{e9}/", UrlError::Malformed),
            ("https://h\\@e/", UrlError::Malformed),
        ] {
            assert_eq!(HttpsUrl::parse(value), Err(fault), "{value:?}");
        }
        for userinfo_only in ["https://user@", "https://user@/p", "https://user:pw@:1/"] {
            assert!(
                matches!(
                    HttpsUrl::parse(userinfo_only),
                    Err(UrlError::Malformed | UrlError::Userinfo)
                ),
                "{userinfo_only:?}"
            );
        }
        for value in [
            "https://h",
            "https://h:443/p?q=1",
            "https://h:1/",
            "https://h:65535/",
            "https://[::1]/",
            "https://[::1]:8443/",
            "HTTPS://H/",
        ] {
            assert_eq!(
                HttpsUrl::parse(value).map(|url| url.as_str().to_owned()),
                Ok(value.to_owned()),
                "{value:?}"
            );
        }
        assert_eq!(Error::from(UrlError::NotHttps), Error::NotHttps);
        assert_eq!(Error::from(UrlError::BadPort), Error::BadRequest);
    }

    #[test]
    fn a_client_failure_maps_to_its_kind_and_never_echoes_its_detail() {
        let secret = "https://user:token@host/\u{1b}[2K";
        for (failure, kind) in [
            (
                ureq::Error::RequireHttpsOnly(secret.to_owned()),
                Error::NotHttps,
            ),
            (ureq::Error::BadUri(secret.to_owned()), Error::BadRequest),
            (
                ureq::Error::ConnectProxyFailed(secret.to_owned()),
                Error::Connection,
            ),
            (ureq::Error::TooManyRedirects, Error::Redirect),
            (ureq::Error::Timeout(ureq::Timeout::Global), Error::Timeout),
            (ureq::Error::HostNotFound, Error::HostNotFound),
            (
                ureq::Error::Io(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    secret,
                )),
                Error::Io(std::io::ErrorKind::ConnectionRefused),
            ),
            (ureq::Error::StatusCode(401), Error::Status(401)),
        ] {
            let mapped = Error::from(failure);
            assert_eq!(mapped, kind);
            let text = mapped.to_string();
            assert!(
                !text.contains("token") && !text.contains('\u{1b}'),
                "{text:?}"
            );
        }
    }
}

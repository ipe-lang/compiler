//! Ipe.Email — provider-abstract email send (Resend / SendGrid / SES / SMTP).
//!
//! Mirror of ``. The Ipê records
//! (`EmailMessage` / `Attachment` / `SesConfig` / `SmtpConfig`) and the
//! `EmailProvider` ADT map to the runtime types below via the
//! runtimeOpaqueTypes registry — so the generated `StdEmail*` are `pub use`
//! aliases, Ipê field access + record literals resolve onto these pub fields,
//! and `Resend "key"` / `Ses cfg` construct the enum variants directly.
//!
//! Field names match the Ipê aliases verbatim (camelCase `textBody` /
//! `htmlBody` / `replyTo` / `mimeType` — hence the non_snake_case allow).
//!
//! Providers: Resend + SendGrid + SES (v2, SigV4) over HTTPS.
//! SMTP goes through the `lettre` transport (opportunistic/required STARTTLS or
//! implicit TLS on 465), completing the provider surface.
//!
//! The dry-run switch and the per-provider endpoint overrides are registry
//! keys ([`crate::env_registry::email`]): a dry run short-circuits every
//! provider and returns a synthetic id, and an override replaces one
//! provider's URL for fixtures. A set value its key refuses also refuses the
//! send; it never selects a default.

use super::*;
use crate::secret::Secret;
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

/// `Ipe.Email.EmailAddress` — an opaque, parse-validated email address.
///
/// The ONLY constructor is [`email_address_parse`] which returns `None` for
/// any string that fails the structural check: `user@domain.tld`, no name
/// component, no embedded spaces. A bare `String` can NEVER silently coerce to
/// this type —
/// passing `"not-an-email"` where an `EmailAddress` is expected is a Ipê
/// type error, not a silent send failure.
///
/// `Clone + PartialEq`: addresses are compared (e.g. in reply-to matching).
/// `Debug`: the address is NOT a secret — it is transmitted in email headers.
#[derive(Clone, PartialEq, Debug)]
pub struct EmailAddress(String);

impl std::fmt::Display for EmailAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

crate::stringify::show_row!("EmailAddress", Value, [] EmailAddress, |a| a.0.clone());

/// `EmailAddress.parse : String -> Maybe EmailAddress` — the single parse
/// boundary. Returns `None` when the string is not a structurally valid
/// bare address (`user@domain.tld`). Mirrors `String.isEmail`'s rules.
#[must_use]
pub fn email_address_parse(s: String) -> crate::core::IpeMaybe<EmailAddress> {
    if email_address_is_valid(&s) {
        crate::core::IpeMaybe::Just(EmailAddress(s))
    } else {
        crate::core::IpeMaybe::Nothing
    }
}

/// `EmailAddress.toString : EmailAddress -> String` — recover the address string.
#[must_use]
pub fn email_address_to_string(addr: EmailAddress) -> String {
    addr.0
}

impl EmailAddress {
    /// Borrow the validated address string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Consume into the owned address string.
    #[must_use]
    pub fn into_string(self) -> String {
        self.0
    }
}

/// Structural validation matching `String.isEmail` /  `net/mail.ParseAddress`
/// posture: bare `user@domain.tld`, no name component, no embedded spaces.
fn email_address_is_valid(s: &str) -> bool {
    crate::string::string_is_email(s.to_owned())
}

/// Ipê.Email.EmailMessage — field names/types match the Ipê record alias.
///
/// Address fields (`from`, `to`, `cc`, `bcc`, `replyTo`) carry validated
/// `EmailAddress` values: construction via `parseAddress` is the ONLY path,
/// so an invalid address is a Ipê compile-time type error. Subject, body, and
/// MIME fields remain `String`. Attachment bodies are `Vec<u8>` (Bytes).
#[allow(non_snake_case)]
#[derive(Clone, Debug)]
pub struct EmailMessage {
    pub from: EmailAddress,
    pub to: Vec<EmailAddress>,
    pub cc: Vec<EmailAddress>,
    pub bcc: Vec<EmailAddress>,
    pub subject: String,
    pub textBody: String,
    pub htmlBody: String,
    pub attachments: Vec<EmailAttachment>,
    pub replyTo: EmailAddress,
}

crate::stringify::show_row!(
    "EmailMessage",
    Redacted(Reveal),
    [] EmailMessage,
    shown: |_| crate::stringify::REDACTED_SHOW.to_owned(),
    dev: |m, view| m.dev(view),
);

impl EmailMessage {
    /// The message as `Debug.log` prints it in a dev-posture build: every
    /// field, each attachment through its own dev view.
    #[cfg(feature = "dev-posture")]
    fn dev(&self, view: crate::stringify::View) -> String {
        use crate::stringify::IpeStringify;
        crate::stringify::dev_record(
            "EmailMessage",
            &[
                ("from", self.from.ipe_render(view)),
                ("to", self.to.ipe_render(view)),
                ("cc", self.cc.ipe_render(view)),
                ("bcc", self.bcc.ipe_render(view)),
                ("subject", self.subject.clone()),
                ("textBody", self.textBody.clone()),
                ("htmlBody", self.htmlBody.clone()),
                ("attachments", self.attachments.ipe_render(view)),
                ("replyTo", self.replyTo.ipe_render(view)),
            ],
        )
    }
}

/// Ipê.Email.Attachment — `content` carries the attachment body as raw bytes.
///
/// The Ipê `Attachment.content` field is typed `Bytes` (`Vec<u8>` on Rust),
/// matching the runtime field directly — no `.as_bytes()` / `.into_bytes()`
/// shim is needed at the provider boundary.
#[allow(non_snake_case)]
#[derive(Clone, Debug)]
pub struct EmailAttachment {
    pub filename: String,
    pub mimeType: String,
    /// Attachment body as raw bytes. Pass `File.readBytes` output
    /// (a `Bytes` = `Vec<u8>`) or `Bytes.fromString` for text content.
    pub content: Vec<u8>,
}

crate::stringify::show_row!(
    "EmailAttachment",
    Redacted(Reveal),
    [] EmailAttachment,
    shown: |_| crate::stringify::REDACTED_SHOW.to_owned(),
    dev: |a, _| crate::stringify::dev_record(
        "EmailAttachment",
        &[
            ("filename", a.filename.clone()),
            ("mimeType", a.mimeType.clone()),
            ("content", crate::stringify::dev_bytes(&a.content)),
        ],
    ),
);

/// An attachment whose declared media type parsed: the only form a provider sends.
struct VettedAttachment<'a> {
    attachment: &'a EmailAttachment,
    content_type: lettre::message::header::ContentType,
}

/// `raw` as the media type of one attachment: a `type/subtype` whose subtype is
/// non-empty (the grammar lettre's parser misses at the end of input) and whose
/// type is discrete, then lettre's parse.
///
/// An attachment is one leaf part. A composite type (`multipart`, `message`,
/// RFC 2046 §5) would make a mail reader parse the attachment's bytes as MIME
/// structure, so the program's data could add parts of its own.
fn parse_media_type(raw: &str) -> Option<lettre::message::header::ContentType> {
    let head = raw.split_once(';').map_or(raw, |(head, _)| head);
    let (top, subtype) = head.split_once('/')?;
    if subtype.is_empty()
        || top.eq_ignore_ascii_case("multipart")
        || top.eq_ignore_ascii_case("message")
    {
        return None;
    }
    lettre::message::header::ContentType::parse(raw).ok()
}

/// Parses every attachment's declared media type once, before any provider runs.
///
/// # Errors
///
/// `InvalidInput` naming the first attachment whose `mimeType` is empty, not a
/// MIME type, or a composite one, by position; the value is never echoed.
fn vet_attachments(attachments: &[EmailAttachment]) -> Result<Vec<VettedAttachment<'_>>, IpeError> {
    let total = attachments.len();
    attachments
        .iter()
        .zip(1_usize..)
        .map(|(attachment, position)| {
            parse_media_type(&attachment.mimeType)
                .map(|content_type| VettedAttachment {
                    attachment,
                    content_type,
                })
                .ok_or_else(|| {
                    IpeError::invalid_input(format!(
                        "email.send: attachment {position} of {total} has no valid mimeType \
                         (set one with `Email.withMimeType`, e.g. \"application/pdf\")"
                    ))
                })
        })
        .collect()
}

/// Ipê.Email.SesConfig.
///
/// `secret` is the SES secret access key — a sealed [`Secret`], revealed only
/// inside [`send_ses`] at the SigV4 signing step. `key` (the access-key id)
/// identifies the IAM principal and travels in the request's credential scope,
/// so it is not itself a secret.
#[derive(Clone, Debug)]
pub struct SesConfig {
    pub region: String,
    pub key: String,
    pub secret: Secret,
}

// The dev view names the region and the access-key id; the secret access key
// renders as the marker.
crate::stringify::show_row!(
    "EmailSesConfig",
    Redacted(Reveal),
    [] SesConfig,
    shown: |_| crate::stringify::REDACTED_SHOW.to_owned(),
    dev: |c, _| crate::stringify::dev_record(
        "SesConfig",
        &[
            ("region", c.region.clone()),
            ("key", c.key.clone()),
            ("secret", crate::stringify::REDACTED_SHOW.to_owned()),
        ],
    ),
);

/// Ipê.Email.SmtpConfig.
///
/// `pass` is the SMTP password — a sealed [`Secret`], revealed only inside
/// [`send_smtp`] when building the transport credentials (over a required-TLS
/// channel when a user is configured).
#[derive(Clone, Debug)]
pub struct SmtpConfig {
    pub host: String,
    pub port: i64,
    pub user: String,
    pub pass: Secret,
}

// The dev view names the host, port and user; the password renders as the
// marker.
crate::stringify::show_row!(
    "EmailSmtpConfig",
    Redacted(Reveal),
    [] SmtpConfig,
    shown: |_| crate::stringify::REDACTED_SHOW.to_owned(),
    dev: |c, _| crate::stringify::dev_record(
        "SmtpConfig",
        &[
            ("host", c.host.clone()),
            ("port", c.port.to_string()),
            ("user", c.user.clone()),
            ("pass", crate::stringify::REDACTED_SHOW.to_owned()),
        ],
    ),
);

/// Ipê.Email.EmailProvider — the ADT; variant names match the Ipê ctors.
///
/// The Resend / SendGrid API keys are sealed [`Secret`]s; the SES / SMTP
/// credentials are sealed inside their config records. A provider is `Debug`-
/// safe by construction: every credential it carries redacts under `Debug`
/// (see [`Secret`]), so logging a whole `EmailProvider` never leaks a plaintext.
#[derive(Clone, Debug)]
pub enum EmailProvider {
    Resend(Secret),
    Ses(SesConfig),
    SendGrid(Secret),
    Smtp(SmtpConfig),
}

crate::stringify::show_row!("EmailProvider", Internals, [] EmailProvider, |_| "<Ipe.Email.EmailProvider>".to_owned());

/// The local id of one `Email.send`: 16 hex chars (8 bytes) drawn from the OS
/// random source.
///
/// Drawn before any provider call, so a host whose random source refuses the
/// draw refuses the send and nothing is delivered; the id never carries a
/// clock reading, and two sends never share one by landing on the same tick.
fn email_local_id() -> Result<String, crate::entropy::EntropyError> {
    let mut bytes = [0_u8; 8];
    crate::entropy::fill_entropy(&mut bytes)?;
    Ok(hex::encode(bytes))
}

/// The URL a provider's send posts to: `key`'s override when set, else `default`.
///
/// # Errors
///
/// The refusal naming the variable when the override is set but not a URL of
/// the registry's form; the send is refused, never sent to `default`.
fn email_endpoint(
    key: crate::env_registry::UrlKey,
    default: impl FnOnce() -> String,
) -> Result<String, crate::env_grammar::EnvRefusal> {
    key.read()
        .map(|url| url.map_or_else(default, crate::env_grammar::HttpUrl::into_string))
}

/// Email.send : EmailProvider -> EmailMessage -> Task Error String
pub fn email_send<
    E: From<String> + FromLimitExceeded + FromDecodeFailure + FromIpeError + Send + 'static,
>(
    provider: EmailProvider,
    msg: EmailMessage,
) -> IpeTask<E, String> {
    Box::pin(async move {
        let local = match email_local_id() {
            Ok(local) => local,
            Err(refused) => {
                return IpeResult::Err(E::from_ipe_error(IpeError::unavailable(format!(
                    "email.send: {refused}"
                ))));
            }
        };
        // A message a send would refuse is refused by a dry run too.
        // `msg.from` is an `EmailAddress` — structurally valid by construction;
        // no empty-string guard needed here.
        if msg.to.is_empty() {
            return IpeResult::Err(E::from_ipe_error(IpeError::invalid_input(
                "email.send: at least one recipient required".to_owned(),
            )));
        }
        let attachments = match vet_attachments(&msg.attachments) {
            Ok(attachments) => attachments,
            Err(refused) => return IpeResult::Err(E::from_ipe_error(refused)),
        };
        match crate::env_registry::email::DRY_RUN.read() {
            Ok(crate::env_grammar::EnvFlag::On) => {
                return IpeResult::Ok(format!("dry-run-{local}"));
            }
            Ok(crate::env_grammar::EnvFlag::Off) => {}
            Err(refused) => {
                return IpeResult::Err(E::from_ipe_error(IpeError::invalid_input(format!(
                    "email.send: {refused}"
                ))));
            }
        }
        // Reveal the sealed key ONLY here, at the send boundary — the plaintext
        // exists only as a local passed straight into the provider call, never
        // logged, stored, or returned. For SES / SMTP the reveal happens deeper
        // still, inside the provider fn at the exact signing / auth step.
        match provider {
            EmailProvider::Resend(key) => {
                send_resend(
                    &crate::secret::secret_reveal(key),
                    &msg,
                    &attachments,
                    &local,
                )
                .await
            }
            EmailProvider::SendGrid(key) => {
                send_sendgrid(
                    &crate::secret::secret_reveal(key),
                    &msg,
                    &attachments,
                    &local,
                )
                .await
            }
            EmailProvider::Ses(cfg) => send_ses(&cfg, &msg, &local).await,
            EmailProvider::Smtp(cfg) => send_smtp(&cfg, &msg, &attachments, &local).await,
        }
    })
}

// ──────────────────── HTTP helper ────────────────────

/// POSTs `payload` to a provider; the body of an accepted (2xx) answer, undecoded.
async fn email_post<E: From<String> + FromLimitExceeded + FromIpeError>(
    url: &str,
    headers: &[(&str, String)],
    payload: Vec<u8>,
) -> Result<Vec<u8>, E> {
    // SSRF guard parity with the Http.* client. The provider endpoint is
    // operator-supplied (IPE_EMAIL_ENDPOINT_<PROVIDER>) and the SES host is
    // region-interpolated, so when IPE_HTTP_DENY_PRIVATE is set this pins DNS to
    // a vetted non-private addr — otherwise a crafted endpoint could exfiltrate
    // the bearer token + payload to a metadata/loopback host. Email POSTs never
    // follow redirects.
    let builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(30));
    let builder = match crate::http_client::ssrf_apply(
        builder,
        url,
        crate::http_client::RedirectPolicy::NoRedirects,
    )
    .await
    {
        // `NoRedirects` never spends a redirect budget.
        Ok((b, _)) => b,
        Err(refusal) => {
            return Err(E::from_ipe_error(
                refusal.error_with(format!("http: {refusal}")),
            ));
        }
    };
    let client = match builder.build() {
        Ok(c) => c,
        Err(e) => return Err(crate::http_client::redacted_transport_error(e)),
    };
    let mut rb = client.post(url).body(payload);
    for (k, v) in headers {
        rb = rb.header(*k, v.as_str());
    }
    let resp = match rb.send().await {
        Ok(r) => r,
        Err(e) => return Err(crate::http_client::redacted_transport_error(e)),
    };
    let status = resp.status().as_u16();
    // Bound the provider response by STREAMING bytes up to a hard cap, never by
    // trusting `Content-Length`: a misbehaving/compromised endpoint can declare a
    // small (or omit the) length and then stream unboundedly, so a length-only
    // precheck is bypassable. Mirror `http_client::read_body_capped`'s incremental
    // cap. Provider id-JSON responses are tiny; 1 MiB is a generous ceiling.
    let body = read_email_body_capped::<E>(resp, EMAIL_RESPONSE_CAP).await?;
    accepted_body(status, body)
}

/// A provider answer's body if its status accepted the send, or the refusal the program sees.
///
/// Only a 2xx status accepts: under `NoRedirects` a 3xx is an endpoint that is
/// not the provider's API, and nothing was sent. A refusal is reported by its
/// status number alone: the provider's body can echo the request (a recipient
/// address) and is never folded into the error. Its kind says whether a retry
/// can help: a rejected credential is `PermissionDenied`, a provider that is
/// busy or failing (408, 429, 5xx) is `Unavailable`, any other answer is
/// `InvalidInput`.
fn accepted_body<E: FromIpeError>(status: u16, body: Vec<u8>) -> Result<Vec<u8>, E> {
    let refused = || format!("email: provider answered status {status}");
    match status {
        200..=299 => Ok(body),
        401 | 403 => Err(E::from_ipe_error(
            IpeError::permission_denied().with_message(refused()),
        )),
        408 | 429 | 500..=u16::MAX => Err(E::from_ipe_error(IpeError::unavailable(refused()))),
        0..=199 | 300..=499 => Err(E::from_ipe_error(IpeError::invalid_input(refused()))),
    }
}

/// An accepted answer's body as the JSON it must be.
///
/// A body that is not JSON (or not UTF-8) is a `Decode` error, never a value
/// read as "no id". Only a provider whose API answers with JSON reads its body:
/// SendGrid's accepted answer has none.
fn provider_json<E: FromDecodeFailure>(body: &[u8]) -> Result<serde_json::Value, E> {
    crate::json_text::from_slice(body)
        .map_err(|_| E::from_decode_failure("email: provider response is not JSON".to_owned()))
}

/// Hard cap on a provider HTTP response body (1 MiB). Provider id-JSON responses
/// are a few hundred bytes; anything past this is a misbehaving/compromised
/// endpoint and is rejected rather than buffered.
const EMAIL_RESPONSE_CAP: usize = 1024 * 1024;

/// Appends `chunk` to `buf` when the total stays within `cap` bytes; otherwise
/// the provider-response ceiling refusal, leaving `buf` unchanged.
fn append_within_cap(buf: &mut Vec<u8>, chunk: &[u8], cap: usize) -> Result<(), LimitRefusal> {
    if buf.len().saturating_add(chunk.len()) > cap {
        return Err(LimitRefusal::new(format!(
            "email: provider response too large (> {cap} bytes)"
        )));
    }
    buf.extend_from_slice(chunk);
    Ok(())
}

/// Read a response body's bytes, bounding the buffered bytes at `cap` by
/// draining the byte stream incrementally. Unlike `Content-Length`, this can't be
/// defeated by a lying/omitted header or a chunked/compressed body — the resident
/// buffer is bounded to `cap` regardless. The bytes are not decoded here: the
/// JSON parse in [`provider_json`] is the one strict read of them.
async fn read_email_body_capped<E: From<String> + FromLimitExceeded>(
    resp: reqwest::Response,
    cap: usize,
) -> Result<Vec<u8>, E> {
    use futures_util::StreamExt;
    let mut buf: Vec<u8> = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = match chunk {
            Ok(b) => b,
            // A body-read transport error can echo the endpoint URL, as a send error can.
            Err(e) => return Err(crate::http_client::redacted_transport_error(e)),
        };
        if let Err(refusal) = append_within_cap(&mut buf, &bytes, cap) {
            return Err(refusal.into_error());
        }
    }
    Ok(buf)
}

// ──────────────────── Resend ────────────────────

async fn send_resend<E: From<String> + FromLimitExceeded + FromDecodeFailure + FromIpeError>(
    api_key: &str,
    m: &EmailMessage,
    attachments: &[VettedAttachment<'_>],
    local: &str,
) -> IpeResult<E, String> {
    if api_key.is_empty() {
        return IpeResult::Err(E::from_ipe_error(IpeError::invalid_input(
            "email.send/Resend: empty API key".to_owned(),
        )));
    }
    let mut body = serde_json::Map::new();
    body.insert("from".into(), m.from.as_str().to_string().into());
    body.insert("to".into(), to_json_array(&m.to));
    body.insert("subject".into(), m.subject.clone().into());
    if !m.cc.is_empty() {
        body.insert("cc".into(), to_json_array(&m.cc));
    }
    if !m.bcc.is_empty() {
        body.insert("bcc".into(), to_json_array(&m.bcc));
    }
    if !m.textBody.is_empty() {
        body.insert("text".into(), m.textBody.clone().into());
    }
    if !m.htmlBody.is_empty() {
        body.insert("html".into(), m.htmlBody.clone().into());
    }
    body.insert("reply_to".into(), m.replyTo.as_str().to_string().into());
    if !attachments.is_empty() {
        let atts: Vec<serde_json::Value> = attachments
            .iter()
            .map(|vetted| {
                let a = vetted.attachment;
                // Resend expects `content` as a base64 string. Encode the body
                // bytes directly so every byte value round-trips correctly.
                serde_json::json!({
                    "filename": a.filename,
                    "content_type": a.mimeType,
                    "content": B64.encode(&a.content),
                })
            })
            .collect();
        body.insert("attachments".into(), atts.into());
    }
    let payload = serde_json::to_vec(&serde_json::Value::Object(body)).unwrap_or_default();
    let endpoint = match email_endpoint(crate::env_registry::email::RESEND_ENDPOINT, || {
        crate::env_registry::email::RESEND_DEFAULT_URL.to_owned()
    }) {
        Ok(endpoint) => endpoint,
        Err(refused) => {
            return IpeResult::Err(E::from_ipe_error(IpeError::invalid_input(format!(
                "email.send/Resend: {refused}"
            ))));
        }
    };
    let resp: serde_json::Value = match email_post::<E>(
        &endpoint,
        &[
            ("Authorization", format!("Bearer {}", api_key)),
            ("Content-Type", "application/json".to_string()),
        ],
        payload,
    )
    .await
    .and_then(|body| provider_json(&body))
    {
        Ok(v) => v,
        Err(e) => return IpeResult::Err(e),
    };
    let id = resp
        .get("id")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("resend-{local}"));
    IpeResult::Ok(id)
}

// ──────────────────── SendGrid ────────────────────

async fn send_sendgrid<E: From<String> + FromLimitExceeded + FromDecodeFailure + FromIpeError>(
    api_key: &str,
    m: &EmailMessage,
    attachments: &[VettedAttachment<'_>],
    local: &str,
) -> IpeResult<E, String> {
    if api_key.is_empty() {
        return IpeResult::Err(E::from_ipe_error(IpeError::invalid_input(
            "email.send/SendGrid: empty API key".to_owned(),
        )));
    }
    let mut personalisation = serde_json::Map::new();
    personalisation.insert("to".into(), addr_objs(&m.to));
    if !m.cc.is_empty() {
        personalisation.insert("cc".into(), addr_objs(&m.cc));
    }
    if !m.bcc.is_empty() {
        personalisation.insert("bcc".into(), addr_objs(&m.bcc));
    }
    let mut content: Vec<serde_json::Value> = Vec::new();
    if !m.textBody.is_empty() {
        content.push(serde_json::json!({ "type": "text/plain", "value": m.textBody }));
    }
    if !m.htmlBody.is_empty() {
        content.push(serde_json::json!({ "type": "text/html", "value": m.htmlBody }));
    }
    let mut body = serde_json::json!({
        "personalizations": [ serde_json::Value::Object(personalisation) ],
        "from": { "email": m.from.as_str() },
        "subject": m.subject,
        "content": content,
    });
    json_obj_set(
        &mut body,
        "reply_to",
        serde_json::json!({ "email": m.replyTo.as_str() }),
    );
    if !attachments.is_empty() {
        // SendGrid v3 attachments: base64 `content` (the field is `Vec<u8>`
        // so encode directly — no conversion), `filename`, `type` (MIME),
        // `disposition`.
        let atts: Vec<serde_json::Value> = attachments
            .iter()
            .map(|vetted| {
                let a = vetted.attachment;
                serde_json::json!({
                    "content": B64.encode(&a.content),
                    "filename": a.filename,
                    "type": a.mimeType,
                    "disposition": "attachment",
                })
            })
            .collect();
        json_obj_set(&mut body, "attachments", atts.into());
    }
    let payload = serde_json::to_vec(&body).unwrap_or_default();
    let endpoint = match email_endpoint(crate::env_registry::email::SENDGRID_ENDPOINT, || {
        crate::env_registry::email::SENDGRID_DEFAULT_URL.to_owned()
    }) {
        Ok(endpoint) => endpoint,
        Err(refused) => {
            return IpeResult::Err(E::from_ipe_error(IpeError::invalid_input(format!(
                "email.send/SendGrid: {refused}"
            ))));
        }
    };
    // SendGrid accepts with `202` and an empty body: the status is the whole answer.
    match email_post::<E>(
        &endpoint,
        &[
            ("Authorization", format!("Bearer {}", api_key)),
            ("Content-Type", "application/json".to_string()),
        ],
        payload,
    )
    .await
    {
        Ok(_) => IpeResult::Ok(format!("sendgrid-{local}")),
        Err(e) => IpeResult::Err(e),
    }
}

/// Total `obj[key] = val` for a serde_json Value (no-op if `v` isn't an object,
/// which can't happen for the `json!({…})`-built objects here). Avoids the
/// panic-capable `Value` IndexMut.
fn json_obj_set(v: &mut serde_json::Value, key: &str, val: serde_json::Value) {
    if let Some(o) = v.as_object_mut() {
        o.insert(key.to_string(), val);
    }
}

// ──────────────────── SES v2 (SigV4) ────────────────────

async fn send_ses<E: From<String> + FromLimitExceeded + FromDecodeFailure + FromIpeError>(
    cfg: &SesConfig,
    m: &EmailMessage,
    local: &str,
) -> IpeResult<E, String> {
    // Reveal the sealed secret access key ONCE, here at the send boundary — it is
    // consumed only by `ses_sign_v4` below (the SigV4 HMAC chain) and is never
    // logged or returned. The empty-key precheck reads the revealed local, not
    // the `Secret` (which has no `is_empty`, by design).
    let secret = crate::secret::secret_reveal(cfg.secret.clone());
    if cfg.region.is_empty() || cfg.key.is_empty() || secret.is_empty() {
        return IpeResult::Err(E::from_ipe_error(IpeError::invalid_input(
            "email.send/Ses: region+key+secret required".to_owned(),
        )));
    }
    // SES v2 simple-content (used below) cannot carry attachments — that needs the
    // raw-MIME (Content.Raw) path, which this module does not build. Rather than
    // SILENTLY DROP attachments (data loss), fail loudly. Resend/SendGrid/SMTP
    // support attachments.
    if !m.attachments.is_empty() {
        return IpeResult::Err(E::from_ipe_error(IpeError::invalid_input(
            "email.send/Ses: attachments require the raw-MIME path, not yet supported on SES \
             (use Resend / SendGrid / SMTP for attachments)"
                .to_owned(),
        )));
    }
    // SSRF guard: `region` is interpolated into the SES host
    // (`email.{region}.amazonaws.com`) AND the SigV4 credential scope. An
    // attacker-controlled region containing `/`, `.`, `@`, `:` or other URL
    // metacharacters would redirect the signed request to an arbitrary host.
    // AWS region names are `[a-z0-9-]+` only — reject anything else.
    if !cfg
        .region
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return IpeResult::Err(E::from_ipe_error(IpeError::invalid_input(
            "email.send/Ses: invalid region (must match [a-z0-9-])".to_owned(),
        )));
    }
    let mut simple = serde_json::json!({
        "Subject": { "Data": m.subject, "Charset": "UTF-8" },
        "Body": { "Text": { "Data": m.textBody, "Charset": "UTF-8" } },
    });
    if !m.htmlBody.is_empty()
        && let Some(b) = simple
            .get_mut("Body")
            .and_then(serde_json::Value::as_object_mut)
    {
        b.insert(
            "Html".to_string(),
            serde_json::json!({ "Data": m.htmlBody, "Charset": "UTF-8" }),
        );
    }
    let to_strings: Vec<&str> = m.to.iter().map(|a| a.as_str()).collect();
    let cc_strings: Vec<&str> = m.cc.iter().map(|a| a.as_str()).collect();
    let bcc_strings: Vec<&str> = m.bcc.iter().map(|a| a.as_str()).collect();
    let mut destination = serde_json::json!({ "ToAddresses": to_strings });
    if !m.cc.is_empty() {
        json_obj_set(
            &mut destination,
            "CcAddresses",
            serde_json::json!(cc_strings),
        );
    }
    if !m.bcc.is_empty() {
        json_obj_set(
            &mut destination,
            "BccAddresses",
            serde_json::json!(bcc_strings),
        );
    }
    let body = serde_json::json!({
        "FromEmailAddress": m.from.as_str(),
        "Destination": destination,
        "Content": { "Simple": simple },
    });
    let payload = serde_json::to_vec(&body).unwrap_or_default();

    let host = format!("email.{}.amazonaws.com", cfg.region);
    let endpoint = match email_endpoint(crate::env_registry::email::SES_ENDPOINT, || {
        format!(
            "https://{host}{}",
            crate::env_registry::email::SES_DEFAULT_PATH
        )
    }) {
        Ok(endpoint) => endpoint,
        Err(refused) => {
            return IpeResult::Err(E::from_ipe_error(IpeError::invalid_input(format!(
                "email.send/Ses: {refused}"
            ))));
        }
    };
    let headers = ses_sign_v4(&host, &cfg.region, &cfg.key, &secret, &payload);
    let header_refs: Vec<(&str, String)> = headers.iter().map(|(k, v)| (*k, v.clone())).collect();
    match email_post::<E>(&endpoint, &header_refs, payload)
        .await
        .and_then(|body| provider_json::<E>(&body))
    {
        Ok(_) => IpeResult::Ok(format!("ses-{local}")),
        Err(e) => IpeResult::Err(e),
    }
}

fn hex_sha256(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    hex::encode(h.finalize())
}

fn hmac_bytes(key: &[u8], msg: &[u8]) -> Vec<u8> {
    // STRUCTURALLY-DEAD Err: `Hmac<D>::new_from_slice` returns `Ok` for any key.
    // Kept as a LOUD `.expect`, not eliminated: this helper is called five times in
    // the SigV4 key-derivation chain (each output keys the next), so a threaded dead
    // Result Err that a caller `.unwrap_or(vec![])`s would substitute an empty/wrong
    // MAC and forge a plausible-but-invalid AWS signature — a silent-wrong-crypto
    // defect the loud `.expect` prevents. See the ledger for the full verdict.
    // IPE-RUST-AUDIT:ACCEPTED (Arthur Maciel) — structurally-dead HMAC InvalidLength in the SES SigV4 chain; loud .expect beats a dead Result Err that could become a silent wrong signature [ledger #2]
    #[allow(clippy::expect_used)]
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    mac.finalize().into_bytes().to_vec()
}

fn ses_sign_v4(
    host: &str,
    region: &str,
    key: &str,
    secret: &str,
    payload: &[u8],
) -> Vec<(&'static str, String)> {
    // AWS SigV4 timestamps. Format YYYYMMDDTHHMMSSZ + YYYYMMDD.
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let (amz_date, date_stamp) = sigv4_timestamps(secs);

    let canonical_request = [
        "POST",
        "/v2/email/outbound-emails",
        "",
        "content-type:application/json",
        &format!("host:{}", host),
        &format!("x-amz-date:{}", amz_date),
        "",
        "content-type;host;x-amz-date",
        &hex_sha256(payload),
    ]
    .join("\n");

    let credential_scope = format!("{}/{}/ses/aws4_request", date_stamp, region);
    let string_to_sign = [
        "AWS4-HMAC-SHA256",
        &amz_date,
        &credential_scope,
        &hex_sha256(canonical_request.as_bytes()),
    ]
    .join("\n");

    let k_date = hmac_bytes(format!("AWS4{}", secret).as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_bytes(&k_date, region.as_bytes());
    let k_service = hmac_bytes(&k_region, b"ses");
    let k_signing = hmac_bytes(&k_service, b"aws4_request");
    let signature = hex::encode(hmac_bytes(&k_signing, string_to_sign.as_bytes()));

    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders=content-type;host;x-amz-date, Signature={}",
        key, credential_scope, signature
    );
    vec![
        ("Content-Type", "application/json".to_string()),
        ("Host", host.to_string()),
        ("X-Amz-Date", amz_date),
        ("Authorization", auth),
    ]
}

// Convert a Unix-epoch second count into (YYYYMMDDTHHMMSSZ, YYYYMMDD) in UTC
// without pulling chrono into this module's hot path (chrono IS available, but
// a self-contained civil-from-days keeps the SigV4 logic auditable).
fn sigv4_timestamps(epoch_secs: u64) -> (String, String) {
    let days = (epoch_secs / 86_400) as i64;
    let rem = epoch_secs % 86_400;
    let (hh, mm, ss) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let (y, mo, d) = civil_from_days(days);
    (
        format!("{:04}{:02}{:02}T{:02}{:02}{:02}Z", y, mo, d, hh, mm, ss),
        format!("{:04}{:02}{:02}", y, mo, d),
    )
}

// Howard Hinnant's civil_from_days — days since 1970-01-01 -> (y, m, d).
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

// ──────────────────── SMTP (lettre) ────────────────────

/// `Ipe.Email.send (Smtp cfg) msg` — SMTP transport via `lettre`: connect to
/// host:port, **opportunistic STARTTLS** (upgrade to TLS when the server
/// advertises it, plaintext otherwise), PLAIN auth when a user is configured.
/// lettre's builder assembles standards-compliant MIME (text/html alternative
/// plus attachments); not byte-identical to a hand-rolled wire, but the
/// delivered message (from/to/cc/bcc/reply-to/subject/body/attachments) is
/// equivalent. A local plaintext catcher (no STARTTLS advertised) is reachable
/// via the opportunistic fallback, which is how this is verified.
async fn send_smtp<E: FromIpeError>(
    cfg: &SmtpConfig,
    m: &EmailMessage,
    attachments: &[VettedAttachment<'_>],
    local: &str,
) -> IpeResult<E, String> {
    use lettre::message::{Attachment, Mailbox, MultiPart, SinglePart};
    use lettre::transport::smtp::authentication::Credentials;
    use lettre::transport::smtp::client::{Tls, TlsParameters};
    use lettre::{AsyncSmtpTransport, AsyncTransport, Message, Tokio1Executor};

    let refuse = |refused: IpeError| IpeResult::Err(E::from_ipe_error(refused));
    if cfg.host.is_empty() || cfg.port == 0 {
        return refuse(IpeError::invalid_input(
            "email.send/Smtp: host+port required".to_owned(),
        ));
    }

    // lettre's address grammar is narrower than `EmailAddress`'s; its refusal
    // text goes to the operator log, and the program sees the field and the id.
    let parse_mbox = |field: &str, addr: &EmailAddress| -> Result<Mailbox, IpeError> {
        addr.as_str().parse::<Mailbox>().map_err(|e| {
            let err_id = crate::core::note_foreign_error(e);
            IpeError::invalid_input(format!(
                "email.send/Smtp: a {field} address SMTP does not accept (ref {err_id})"
            ))
        })
    };

    let mut builder = Message::builder();
    builder = match parse_mbox("from", &m.from) {
        Ok(mb) => builder.from(mb),
        Err(e) => return refuse(e),
    };
    for to in &m.to {
        match parse_mbox("to", to) {
            Ok(mb) => builder = builder.to(mb),
            Err(e) => return refuse(e),
        }
    }
    for cc in &m.cc {
        match parse_mbox("cc", cc) {
            Ok(mb) => builder = builder.cc(mb),
            Err(e) => return refuse(e),
        }
    }
    for bcc in &m.bcc {
        match parse_mbox("bcc", bcc) {
            Ok(mb) => builder = builder.bcc(mb),
            Err(e) => return refuse(e),
        }
    }
    match parse_mbox("replyTo", &m.replyTo) {
        Ok(mb) => builder = builder.reply_to(mb),
        Err(e) => return refuse(e),
    }
    builder = builder.subject(m.subject.clone());

    // Body: text/html alternative when both are set, else a single part. lettre
    // rejects an empty body, so an all-empty message sends a single space.
    let content: MultiPart = match (m.textBody.is_empty(), m.htmlBody.is_empty()) {
        (false, false) => MultiPart::alternative()
            .singlepart(SinglePart::plain(m.textBody.clone()))
            .singlepart(SinglePart::html(m.htmlBody.clone())),
        (true, false) => MultiPart::related().singlepart(SinglePart::html(m.htmlBody.clone())),
        (false, true) => MultiPart::related().singlepart(SinglePart::plain(m.textBody.clone())),
        (true, true) => MultiPart::related().singlepart(SinglePart::plain(" ".to_string())),
    };

    let built = if attachments.is_empty() {
        builder.multipart(content)
    } else {
        let mut mixed = MultiPart::mixed().multipart(content);
        for vetted in attachments {
            let att = vetted.attachment;
            // `att.content` is already `Vec<u8>` — pass directly to lettre.
            mixed = mixed.singlepart(
                Attachment::new(att.filename.clone())
                    .body(att.content.clone(), vetted.content_type.clone()),
            );
        }
        builder.multipart(mixed)
    };
    let email = match built {
        Ok(e) => e,
        Err(e) => {
            let err_id = crate::core::note_foreign_error(e);
            return refuse(IpeError::invalid_input(format!(
                "email.send/Smtp: the message could not be assembled (ref {err_id})"
            )));
        }
    };

    // Transport TLS policy. PLAIN auth must NEVER ride a cleartext channel: when
    // credentials are configured a network MITM that strips the STARTTLS
    // advertisement would otherwise harvest user/pass under opportunistic mode.
    // So: port 465 → implicit TLS (Wrapper); credentials set → STARTTLS REQUIRED
    // (no cleartext fallback); no credentials → opportunistic STARTTLS
    // (unauthenticated relay — nothing secret to leak).
    let tls = match TlsParameters::new(cfg.host.clone()) {
        Ok(t) => t,
        Err(e) => {
            let err_id = crate::core::note_foreign_error(e);
            return refuse(IpeError::invalid_input(format!(
                "email.send/Smtp: the host is not one TLS can verify (ref {err_id})"
            )));
        }
    };
    let tls_policy = if cfg.port == 465 {
        Tls::Wrapper(tls)
    } else if !cfg.user.is_empty() {
        Tls::Required(tls)
    } else {
        Tls::Opportunistic(tls)
    };
    // Validate the port range before narrowing: `cfg.port` is an i64 from Ipê, so
    // a bare `as u16` truncates (65536 → 0, 70000 → 4464, -1 → 65535) and would
    // silently dial a wrong/garbage port. Surface a clear Err instead.
    let port = match u16::try_from(cfg.port) {
        Ok(p) => p,
        Err(_) => {
            return refuse(IpeError::invalid_input(
                "email.send/Smtp: port out of range (1-65535)".to_owned(),
            ));
        }
    };
    // SSRF guard — same policy as the reqwest (HTTP POST) path that attaches the
    // bearer token: if a private/loopback host slipped through the operator config,
    // deny before lettre dials. Credentials (cfg.user / cfg.pass) must not ride an
    // unguarded channel to a metadata or loopback endpoint. Under deny-private the
    // transport dials the vetted address, never the name (a second resolution
    // could rebind to an internal host); the certificate is still verified
    // against `cfg.host`, which `TlsParameters` carries.
    let configured = crate::ssrf::ConfiguredHost::from_config(cfg.host.clone());
    let vetted = match crate::ssrf::VettedDial::for_configured_host(&configured, port).await {
        Ok(vetted) => vetted,
        Err(refusal) => return refuse(refusal.error_with(format!("email.send/Smtp: {refusal}"))),
    };
    // Explicit transport deadline matching the reqwest path's 30s bound, so a
    // stalled SMTP peer (STARTTLS handshake is multi-round-trip) can't hold the
    // task open on lettre's default timeout.
    let mut tb =
        AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(vetted.dial_host(&cfg.host))
            .port(port)
            .tls(tls_policy)
            .timeout(Some(std::time::Duration::from_secs(30)));
    if !cfg.user.is_empty() {
        // Reveal the sealed password ONLY here, at the AUTH step — the plaintext
        // is moved straight into lettre's `Credentials` and is never logged or
        // returned. The TLS policy above already forced `Tls::Required` whenever a
        // user is set, so these credentials never ride a cleartext channel.
        tb = tb.credentials(Credentials::new(
            cfg.user.clone(),
            crate::secret::secret_reveal(cfg.pass.clone()),
        ));
    }
    let transport = tb.build();

    match transport.send(email).await {
        Ok(_) => IpeResult::Ok(format!("smtp-{local}")),
        Err(e) => refuse(smtp_failure(e)),
    }
}

/// A refused SMTP send as the program sees it: the reply code, never the server's text.
///
/// A server's reply can echo the message (a recipient address), so the whole
/// error goes to the operator log under a correlation id, and the program sees
/// only the code and that id. A permanent refusal is `InvalidInput` (resending
/// the same message fails the same way); every other failure is `Unavailable`.
fn smtp_failure(e: lettre::transport::smtp::Error) -> IpeError {
    let code = e.status();
    let permanent = e.is_permanent();
    let err_id = crate::core::note_foreign_error(e);
    let message = match code {
        Some(code) => format!("email.send/Smtp: server answered {code} (ref {err_id})"),
        None => format!("email.send/Smtp: transport failed (ref {err_id})"),
    };
    if permanent {
        IpeError::invalid_input(message)
    } else {
        IpeError::unavailable(message)
    }
}

// ──────────────────── small helpers ────────────────────

fn to_json_array(xs: &[EmailAddress]) -> serde_json::Value {
    serde_json::Value::Array(
        xs.iter()
            .map(|a| serde_json::Value::String(a.as_str().to_string()))
            .collect(),
    )
}

fn addr_objs(xs: &[EmailAddress]) -> serde_json::Value {
    serde_json::Value::Array(
        xs.iter()
            .map(|a| serde_json::json!({ "email": a.as_str() }))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Prove the refusal: a send's local id is a random 64-bit draw, never a
    /// nanosecond clock reading. A clock id is the little-endian count of
    /// nanoseconds since 1970, whose top byte stays below `0x40` until past
    /// 2100, so 64 ids that all keep their top byte below `0x40` are a clock,
    /// not a draw (chance under 1e-38 for a uniform one).
    #[test]
    fn local_id_is_a_random_draw_not_a_clock_reading() {
        let ids: Vec<[u8; 8]> = (0..64)
            .filter_map(|_| email_local_id().ok())
            .filter_map(|id| hex::decode(id).ok())
            .filter_map(|bytes| <[u8; 8]>::try_from(bytes).ok())
            .collect();
        assert_eq!(ids.len(), 64, "every local id is 16 hex digits");
        assert!(
            ids.iter()
                .any(|id| id.last().is_some_and(|top| *top >= 0x40)),
            "every local id reads as a nanosecond clock: {ids:x?}"
        );
    }

    /// A provider body filling the cap exactly is kept; one byte more is a
    /// `LimitExceeded` refusal.
    #[test]
    fn provider_response_one_byte_past_the_cap_is_limit_exceeded() {
        let mut buf = Vec::new();
        assert_eq!(append_within_cap(&mut buf, b"abcd", 4), Ok(()));
        let refused: IpeError = match append_within_cap(&mut buf, b"e", 4) {
            Ok(()) => {
                IpeError::unexpected("a fifth byte past a 4-byte cap was admitted".to_owned())
            }
            Err(refusal) => refusal.into_error(),
        };
        assert_eq!(
            refused,
            IpeError::limit_exceeded("email: provider response too large (> 4 bytes)")
        );
        assert_eq!(buf, b"abcd");
    }

    /// A success body that is not JSON, UTF-8 or not, is a `Decode` refusal,
    /// never a value that reads as "no id".
    #[test]
    fn provider_non_json_success_is_decode() {
        let refused = IpeError::decode("email: provider response is not JSON".to_owned());
        for body in [&b"\xFF"[..], b"not json", b""] {
            assert_eq!(
                provider_json::<IpeError>(body),
                Err(refused.clone()),
                "body {body:?}"
            );
        }
        assert_eq!(
            provider_json::<IpeError>(br#"{"id":"m-1"}"#),
            Ok(serde_json::json!({ "id": "m-1" }))
        );
    }

    /// A failure status is reported by its number; the provider's body, which
    /// can echo the request, never reaches the error.
    #[test]
    fn provider_error_status_never_echoes_body() {
        for body in [&br#"{"x":"SENTINEL"}"#[..], b"SENTINEL \xFF"] {
            let refused = accepted_body::<IpeError>(422, body.to_vec());
            assert_eq!(
                refused,
                Err(IpeError::invalid_input(
                    "email: provider answered status 422".to_owned()
                ))
            );
            let Err(IpeError::Error(_, info)) = refused else {
                return;
            };
            assert!(!info.message.contains("SENTINEL"), "{}", info.message);
        }
    }

    /// Only a 2xx status accepts a send; every other answer is kinded by what
    /// a retry can do, on every boundary of each band, and its message is the
    /// status alone. A 3xx is a refusal: under `NoRedirects` nothing was sent.
    #[test]
    fn provider_error_status_kind_says_whether_a_retry_helps() {
        let kind_of = |status: u16| match accepted_body::<IpeError>(status, b"{}".to_vec()) {
            Err(IpeError::Error(kind, info)) => {
                assert_eq!(
                    info.message,
                    format!("email: provider answered status {status}")
                );
                Some(kind)
            }
            Ok(_) => None,
        };
        for status in [200, 202, 204, 299] {
            assert_eq!(kind_of(status), None, "{status}");
        }
        for status in [0, 100, 199, 300, 301, 302, 304, 307, 308, 399] {
            assert_eq!(
                kind_of(status),
                Some(IpeErrorKind::InvalidInput),
                "{status}"
            );
        }
        for status in [400, 402, 404, 407, 409, 422, 428, 430, 499] {
            assert_eq!(
                kind_of(status),
                Some(IpeErrorKind::InvalidInput),
                "{status}"
            );
        }
        for status in [401, 403] {
            assert_eq!(
                kind_of(status),
                Some(IpeErrorKind::PermissionDenied),
                "{status}"
            );
        }
        for status in [408, 429, 500, 503, 599, 999, u16::MAX] {
            assert_eq!(kind_of(status), Some(IpeErrorKind::Unavailable), "{status}");
        }
    }

    /// A plaintext HTTP peer that answers its first request with `reply`.
    async fn provider_answering(reply: &'static [u8]) -> u16 {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let peer = async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut request = vec![0_u8; 64 * 1024];
            let _ = sock.read(&mut request).await;
            let _ = sock.write_all(reply).await;
            let _ = sock.shutdown().await;
        };
        crate::threads::spawn_service("email-test-http", "a fake provider API", peer)
            .expect("a test runtime is running");
        port
    }

    /// A message with one recipient.
    fn one_recipient_message() -> EmailMessage {
        let addr = EmailAddress("a@example.com".to_owned());
        EmailMessage {
            from: addr.clone(),
            to: vec![EmailAddress("b@example.com".to_owned())],
            cc: vec![],
            bcc: vec![],
            subject: "hi".into(),
            textBody: "hello".into(),
            htmlBody: String::new(),
            attachments: vec![],
            replyTo: addr,
        }
    }

    /// SendGrid accepts a send with `202` and an empty body: the send succeeds,
    /// and the empty body is never read as JSON. A refused accepted send would
    /// make a caller that retries deliver the message twice.
    #[tokio::test]
    async fn sendgrid_accepted_with_an_empty_body_is_sent() {
        let port = provider_answering(
            b"HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        crate::system::locked_set_var("IPE_HTTP_DENY_PRIVATE", "0");
        let endpoint = crate::env_registry::email::SENDGRID_ENDPOINT.name();
        crate::system::locked_set_var(endpoint, &format!("http://127.0.0.1:{port}/v3/mail/send"));
        let sent = send_sendgrid::<IpeError>("key", &one_recipient_message(), &[], "local").await;
        crate::system::locked_remove_var(endpoint);
        crate::system::locked_remove_var("IPE_HTTP_DENY_PRIVATE");
        assert!(
            matches!(&sent, IpeResult::Ok(id) if id == "sendgrid-local"),
            "an accepted SendGrid send must succeed: {sent:?}"
        );
    }

    /// A set override outside the URL form refuses the send, naming the
    /// variable: the send never falls back to the provider's own URL.
    #[tokio::test]
    async fn malformed_endpoint_override_refuses_the_send() {
        use crate::env_registry::email::{RESEND_ENDPOINT, SENDGRID_ENDPOINT, SES_ENDPOINT};
        let msg = one_recipient_message();
        let ses = SesConfig {
            region: "us-east-1".to_owned(),
            key: "AKIAEXAMPLE".to_owned(),
            secret: crate::secret::secret_from_string("key".to_owned()),
        };
        for endpoint in [RESEND_ENDPOINT, SENDGRID_ENDPOINT, SES_ENDPOINT] {
            crate::system::locked_set_var(endpoint.name(), "api.example.com/emails");
            let sent = if endpoint == RESEND_ENDPOINT {
                send_resend::<IpeError>("key", &msg, &[], "local").await
            } else if endpoint == SENDGRID_ENDPOINT {
                send_sendgrid::<IpeError>("key", &msg, &[], "local").await
            } else {
                send_ses::<IpeError>(&ses, &msg, "local").await
            };
            crate::system::locked_remove_var(endpoint.name());
            assert!(
                matches!(&sent, IpeResult::Err(IpeError::Error(IpeErrorKind::InvalidInput, info))
                    if info.message.starts_with("email.send/")
                        && info.message.contains(endpoint.name())
                        && info.message.contains("http://")),
                "{}: a malformed override must refuse the send: {sent:?}",
                endpoint.name()
            );
        }
    }

    /// A set dry-run switch outside the flag spellings refuses the send naming
    /// the variable, never delivering as if it were off.
    #[tokio::test]
    async fn malformed_dry_run_refuses_the_send() {
        let dry_run = crate::env_registry::email::DRY_RUN.name();
        crate::system::locked_set_var(dry_run, "yes");
        let sent: IpeResult<IpeError, String> = email_send(
            EmailProvider::Resend(crate::secret::secret_from_string("key".to_owned())),
            one_recipient_message(),
        )
        .await;
        crate::system::locked_remove_var(dry_run);
        assert!(
            matches!(&sent, IpeResult::Err(IpeError::Error(IpeErrorKind::InvalidInput, info))
                if info.message.starts_with("email.send: ") && info.message.contains(dry_run)),
            "a malformed dry-run switch must refuse the send: {sent:?}"
        );
    }

    /// A redirect is not an accepted send, even with a JSON body that names an
    /// id: the provider's API never received the message.
    #[tokio::test]
    async fn provider_redirect_is_not_a_sent_message() {
        let port = provider_answering(
            b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/\r\nContent-Length: 10\r\nConnection: close\r\n\r\n{\"id\":\"x\"}",
        )
        .await;
        crate::system::locked_set_var("IPE_HTTP_DENY_PRIVATE", "0");
        let endpoint = crate::env_registry::email::RESEND_ENDPOINT.name();
        crate::system::locked_set_var(endpoint, &format!("http://127.0.0.1:{port}/emails"));
        let sent = send_resend::<IpeError>("key", &one_recipient_message(), &[], "local").await;
        crate::system::locked_remove_var(endpoint);
        crate::system::locked_remove_var("IPE_HTTP_DENY_PRIVATE");
        assert!(
            matches!(
                &sent,
                IpeResult::Err(IpeError::Error(IpeErrorKind::InvalidInput, info))
                    if info.message == "email: provider answered status 302"
            ),
            "a redirect must refuse the send: {sent:?}"
        );
    }

    /// A provider answer cut short mid-body fails under a correlation id: the
    /// body-read error, which can echo the endpoint URL, goes to the operator
    /// log, never into the program's error.
    #[tokio::test]
    async fn provider_body_read_failure_never_echoes_the_error() {
        let port = provider_answering(
            b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{\"id\"",
        )
        .await;
        crate::system::locked_set_var("IPE_HTTP_DENY_PRIVATE", "0");
        let url = format!("http://127.0.0.1:{port}/?token=SENTINEL");
        let refused = email_post::<String>(&url, &[], Vec::new()).await;
        crate::system::locked_remove_var("IPE_HTTP_DENY_PRIVATE");
        let Err(message) = refused else {
            panic!("a body cut short must refuse the send");
        };
        assert!(
            message.starts_with("external operation failed (ref "),
            "{message}"
        );
        assert!(!message.contains("SENTINEL"), "{message}");
    }

    /// A transport failure names a correlation id, never the endpoint URL,
    /// whose query or userinfo can carry a token.
    #[tokio::test]
    async fn provider_transport_failure_never_echoes_the_endpoint() {
        crate::system::locked_set_var("IPE_HTTP_DENY_PRIVATE", "0");
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|listener| listener.local_addr())
            .map(|addr| addr.port())
            .unwrap_or(1);
        let url = format!("http://user:SENTINEL1@127.0.0.1:{closed}/?token=SENTINEL2");
        let refused = email_post::<String>(&url, &[], Vec::new()).await;
        crate::system::locked_remove_var("IPE_HTTP_DENY_PRIVATE");
        let Err(message) = refused else {
            panic!("a closed port must refuse the send");
        };
        assert!(!message.contains("SENTINEL"), "{message}");
        assert!(message.contains("(ref "), "{message}");
    }

    /// A plaintext SMTP peer that refuses every recipient with `reply`.
    async fn smtp_refusing_recipients(reply: &'static str) -> u16 {
        use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let peer = async move {
            let Ok((sock, _)) = listener.accept().await else {
                return;
            };
            let (read, mut write) = sock.into_split();
            let mut lines = BufReader::new(read).lines();
            let _ = write.write_all(b"220 catcher ESMTP\r\n").await;
            while let Ok(Some(line)) = lines.next_line().await {
                let answer = match line.get(..4).map(str::to_ascii_uppercase).as_deref() {
                    Some("RCPT") => reply,
                    Some("QUIT") => "221 bye\r\n",
                    _ => "250 ok\r\n",
                };
                if write.write_all(answer.as_bytes()).await.is_err() {
                    return;
                }
            }
        };
        crate::threads::spawn_service("email-test-smtp", "a fake SMTP peer", peer)
            .expect("a test runtime is running");
        port
    }

    /// An SMTP refusal reaches the program as its reply code; the server's
    /// text, which echoes the recipient, never does.
    #[tokio::test]
    async fn smtp_refusal_never_echoes_the_server_reply() {
        crate::system::locked_set_var("IPE_HTTP_DENY_PRIVATE", "0");
        let port = smtp_refusing_recipients("550 5.1.1 <SENTINEL@example.com> unknown\r\n").await;
        let cfg = SmtpConfig {
            host: "127.0.0.1".to_owned(),
            port: i64::from(port),
            user: String::new(),
            pass: crate::secret::secret_from_string(String::new()),
        };
        let sent = send_smtp::<IpeError>(&cfg, &one_recipient_message(), &[], "local").await;
        crate::system::locked_remove_var("IPE_HTTP_DENY_PRIVATE");
        let IpeResult::Err(IpeError::Error(kind, info)) = sent else {
            panic!("a refused recipient must fail the send");
        };
        let message = info.message;
        assert_eq!(kind, IpeErrorKind::InvalidInput, "{message}");
        assert!(!message.contains("SENTINEL"), "{message}");
        assert!(
            message.starts_with("email.send/Smtp: server answered 550 (ref "),
            "{message}"
        );
    }

    /// An address `EmailAddress` admits but lettre refuses fails as
    /// `InvalidInput` naming the field; lettre's text, and the address it
    /// echoes, go to the operator log only.
    #[tokio::test]
    async fn smtp_address_lettre_refuses_is_never_echoed() {
        let cfg = SmtpConfig {
            host: "127.0.0.1".to_owned(),
            port: 1,
            user: String::new(),
            pass: crate::secret::secret_from_string(String::new()),
        };
        let mut msg = one_recipient_message();
        msg.cc = vec![EmailAddress("SENTINEL@@example.com".to_owned())];
        let sent = send_smtp::<IpeError>(&cfg, &msg, &[], "local").await;
        let IpeResult::Err(IpeError::Error(kind, info)) = sent else {
            panic!("an address SMTP refuses must fail the send");
        };
        let message = info.message;
        assert_eq!(kind, IpeErrorKind::InvalidInput, "{message}");
        assert!(!message.contains("SENTINEL"), "{message}");
        assert!(
            message.starts_with("email.send/Smtp: a cc address SMTP does not accept (ref "),
            "{message}"
        );
    }

    /// A message with no recipient is `InvalidInput`, under a dry run too.
    #[tokio::test]
    async fn no_recipient_refuses_as_invalid_input() {
        let mut msg = one_recipient_message();
        msg.to = vec![];
        let sent = dry_run_send(msg).await;
        assert!(
            matches!(
                &sent,
                IpeResult::Err(IpeError::Error(IpeErrorKind::InvalidInput, info))
                    if info.message == "email.send: at least one recipient required"
            ),
            "{sent:?}"
        );
    }

    /// An empty API key is `InvalidInput`, refused before anything dials.
    #[tokio::test]
    async fn empty_api_key_refuses_as_invalid_input() {
        let msg = one_recipient_message();
        let resend = send_resend::<IpeError>("", &msg, &[], "local").await;
        let sendgrid = send_sendgrid::<IpeError>("", &msg, &[], "local").await;
        for (sent, expected) in [
            (resend, "email.send/Resend: empty API key"),
            (sendgrid, "email.send/SendGrid: empty API key"),
        ] {
            assert!(
                matches!(
                    &sent,
                    IpeResult::Err(IpeError::Error(IpeErrorKind::InvalidInput, info))
                        if info.message == expected
                ),
                "{expected}: {sent:?}"
            );
        }
    }

    /// An SES configuration that cannot sign or carry the message is
    /// `InvalidInput`, refused before anything dials.
    #[tokio::test]
    async fn ses_config_refusals_are_invalid_input() {
        let ses = |region: &str, secret: &str| SesConfig {
            region: region.to_owned(),
            key: "AKIAEXAMPLE".to_owned(),
            secret: crate::secret::secret_from_string(secret.to_owned()),
        };
        let msg = one_recipient_message();
        let with_attachment = message_attaching("application/pdf");
        for (cfg, message, expected) in [
            (
                ses("", "s"),
                &msg,
                "email.send/Ses: region+key+secret required",
            ),
            (
                ses("us-east-1", ""),
                &msg,
                "email.send/Ses: region+key+secret required",
            ),
            (
                ses("evil.example/x", "s"),
                &msg,
                "email.send/Ses: invalid region (must match [a-z0-9-])",
            ),
            (
                ses("us-east-1", "s"),
                &with_attachment,
                "email.send/Ses: attachments require the raw-MIME path",
            ),
        ] {
            match send_ses::<IpeError>(&cfg, message, "local").await {
                IpeResult::Err(IpeError::Error(IpeErrorKind::InvalidInput, info)) => {
                    assert!(info.message.starts_with(expected), "{}", info.message);
                }
                other => panic!("{expected}: {other:?}"),
            }
        }
    }

    /// A dial target the SSRF gate refuses fails with one kind on the SMTP
    /// dial, the provider POST and `Http.get`: `PermissionDenied`.
    #[tokio::test]
    async fn ssrf_refusal_kind_agrees_across_smtp_provider_post_and_http() {
        crate::system::locked_set_var("IPE_HTTP_DENY_PRIVATE", "1");
        let cfg = SmtpConfig {
            host: "10.0.0.1".to_owned(),
            port: 25,
            user: String::new(),
            pass: crate::secret::secret_from_string(String::new()),
        };
        let smtp = send_smtp::<IpeError>(&cfg, &one_recipient_message(), &[], "local").await;
        let post = email_post::<IpeError>("http://10.0.0.1/", &[], Vec::new()).await;
        let http = match crate::url::url_from_string::<IpeError>("http://10.0.0.1/".to_owned()) {
            IpeResult::Ok(url) => crate::http_client::http_get::<IpeError>(url).await,
            IpeResult::Err(refused) => panic!("the test URL parses: {refused:?}"),
        };
        crate::system::locked_remove_var("IPE_HTTP_DENY_PRIVATE");
        let IpeResult::Err(IpeError::Error(smtp_kind, smtp_info)) = smtp else {
            panic!("a refused SMTP host must not send");
        };
        let Err(IpeError::Error(post_kind, post_info)) = post else {
            panic!("a refused endpoint must not be posted to");
        };
        let IpeResult::Err(IpeError::Error(http_kind, http_info)) = http else {
            panic!("a refused host must not be fetched");
        };
        assert!(
            smtp_info.message.starts_with("email.send/Smtp: blocked"),
            "{}",
            smtp_info.message
        );
        assert!(
            post_info.message.starts_with("http: blocked"),
            "{}",
            post_info.message
        );
        assert!(
            http_info.message.starts_with("http: blocked"),
            "{}",
            http_info.message
        );
        assert_eq!(smtp_kind, IpeErrorKind::PermissionDenied);
        assert_eq!(post_kind, IpeErrorKind::PermissionDenied);
        assert_eq!(http_kind, IpeErrorKind::PermissionDenied);
    }

    /// A URL the SSRF gate cannot read is `InvalidInput`; a refused host is
    /// `PermissionDenied`; a lookup a retry may answer is `Network` or
    /// `Timeout`.
    #[test]
    fn ssrf_url_refusal_kinds() {
        use crate::ssrf::{SsrfRefusal, UrlRefusal};
        let kind_of = |refusal: UrlRefusal| {
            let IpeError::Error(kind, _) = refusal.error_with(String::new());
            kind
        };
        assert_eq!(kind_of(UrlRefusal::NoHost), IpeErrorKind::InvalidInput);
        assert_eq!(
            kind_of(UrlRefusal::MisplacedUserinfo),
            IpeErrorKind::InvalidInput
        );
        let shown = || crate::ssrf::HostShown::Named("mail.example".to_owned());
        for (host, kind) in [
            (SsrfRefusal::LocalSocket, IpeErrorKind::PermissionDenied),
            (SsrfRefusal::UnprovenTarget, IpeErrorKind::PermissionDenied),
            (
                SsrfRefusal::Unresolvable {
                    host: shown(),
                    kind: std::io::ErrorKind::NotFound,
                },
                IpeErrorKind::Network,
            ),
            (
                SsrfRefusal::NoAddresses { host: shown() },
                IpeErrorKind::Network,
            ),
            (
                SsrfRefusal::Timeout {
                    host: shown(),
                    after: std::time::Duration::from_millis(1),
                },
                IpeErrorKind::Timeout,
            ),
        ] {
            assert_eq!(kind_of(UrlRefusal::Host(host)), kind);
        }
    }

    /// One attachment of a one-recipient message.
    fn message_attaching(mime_type: &str) -> EmailMessage {
        let mut msg = one_recipient_message();
        msg.attachments = vec![
            EmailAttachment {
                filename: "ok.pdf".to_owned(),
                mimeType: "application/pdf".to_owned(),
                content: vec![1, 2, 3],
            },
            EmailAttachment {
                filename: "report.bin".to_owned(),
                mimeType: mime_type.to_owned(),
                content: vec![0x9e, 0xfe],
            },
        ];
        msg
    }

    /// Sends `msg` under a dry run: every refusal a real send makes, no dial.
    async fn dry_run_send(msg: EmailMessage) -> IpeResult<IpeError, String> {
        let dry_run = crate::env_registry::email::DRY_RUN.name();
        crate::system::locked_set_var(dry_run, "1");
        let sent = email_send::<IpeError>(
            EmailProvider::SendGrid(crate::secret::secret_from_string("key".into())),
            msg,
        )
        .await;
        crate::system::locked_remove_var(dry_run);
        sent
    }

    /// An attachment with an empty `mimeType` refuses the send, naming its
    /// position; it never ships under a guessed type.
    #[tokio::test]
    async fn attachment_without_a_media_type_refuses_the_send() {
        let sent = dry_run_send(message_attaching("")).await;
        assert!(
            matches!(
                &sent,
                IpeResult::Err(IpeError::Error(IpeErrorKind::InvalidInput, info))
                    if info.message.starts_with("email.send: attachment 2 of 2 has no valid mimeType")
            ),
            "{sent:?}"
        );
    }

    /// A malformed `mimeType`, a header splice or a composite type included,
    /// refuses the send and is never echoed.
    #[tokio::test]
    async fn attachment_with_a_malformed_media_type_refuses_the_send() {
        for malformed in [
            "SENTINEL",
            "SENTINEL/",
            "SENTINEL/;charset=utf-8",
            "text/plain;SENTINEL",
            "/SENTINEL",
            " text/plain",
            "text/plain\r\nBcc: SENTINEL@example.com",
            "text/SENTINEL plain",
            "multipart/mixed; boundary=SENTINEL",
            "MULTIPART/alternative; boundary=\"SENTINEL\"",
            "message/rfc822",
            "Message/external-body; access-type=URL; URL=\"http://SENTINEL/\"",
        ] {
            let sent = dry_run_send(message_attaching(malformed)).await;
            match &sent {
                IpeResult::Err(IpeError::Error(IpeErrorKind::InvalidInput, info)) => {
                    assert!(
                        info.message
                            .starts_with("email.send: attachment 2 of 2 has no valid mimeType"),
                        "{malformed:?}: {}",
                        info.message
                    );
                    assert!(!info.message.contains("SENTINEL"), "{}", info.message);
                }
                other => panic!("{malformed:?} must refuse the send: {other:?}"),
            }
        }
    }

    /// A valid type passes the vetting unchanged, parameters included.
    #[test]
    fn vet_attachments_keeps_a_valid_type() {
        let msg = message_attaching("text/plain; charset=utf-8");
        let vetted = vet_attachments(&msg.attachments).expect("both types parse");
        let types: Vec<&str> = vetted
            .iter()
            .map(|v| v.attachment.mimeType.as_str())
            .collect();
        assert_eq!(types, ["application/pdf", "text/plain; charset=utf-8"]);
    }

    #[tokio::test]
    async fn dry_run_returns_synthetic_id() {
        let dry_run = crate::env_registry::email::DRY_RUN.name();
        crate::system::locked_set_var(dry_run, "1");
        let from_addr = EmailAddress("a@example.com".to_owned());
        let to_addr = EmailAddress("b@example.com".to_owned());
        let msg = EmailMessage {
            from: from_addr.clone(),
            to: vec![to_addr],
            cc: vec![],
            bcc: vec![],
            subject: "hi".into(),
            textBody: "hello".into(),
            htmlBody: String::new(),
            attachments: vec![],
            replyTo: from_addr,
        };
        let r: IpeResult<String, String> = email_send(
            EmailProvider::Resend(crate::secret::secret_from_string("key".into())),
            msg,
        )
        .await;
        match r {
            IpeResult::Ok(id) => assert!(id.starts_with("dry-run-")),
            IpeResult::Err(e) => panic!("dry-run failed: {}", e),
        }
        crate::system::locked_remove_var(dry_run);
    }

    // ── Provider credential secrecy (leak-proof) tests ──────────────────────

    /// The plaintext credential a provider is built from. If ANY `Debug` /
    /// stringify path over an `EmailProvider` echoes this, the test fails.
    const CRED_MARKER: &str = "sk_live_LEAK_MARKER_9f3z";

    /// `Debug`-formatting an `EmailProvider` (or its config records) must render
    /// the sealed credential as the redacted placeholder, never the plaintext —
    /// this is the security invariant the `Secret` typing buys. Covers every
    /// variant: the bare-key `Resend` / `SendGrid` and the config-record
    /// `Ses` / `Smtp`.
    #[test]
    fn provider_debug_never_leaks_the_credential() {
        let providers = vec![
            EmailProvider::Resend(crate::secret::secret_from_string(CRED_MARKER.to_owned())),
            EmailProvider::SendGrid(crate::secret::secret_from_string(CRED_MARKER.to_owned())),
            EmailProvider::Ses(SesConfig {
                region: "us-east-1".to_owned(),
                key: "AKIAEXAMPLE".to_owned(),
                secret: crate::secret::secret_from_string(CRED_MARKER.to_owned()),
            }),
            EmailProvider::Smtp(SmtpConfig {
                host: "smtp.example.com".to_owned(),
                port: 587,
                user: "mailer".to_owned(),
                pass: crate::secret::secret_from_string(CRED_MARKER.to_owned()),
            }),
        ];
        for p in &providers {
            let shown = format!("{p:?}");
            assert!(
                !shown.contains(CRED_MARKER),
                "EmailProvider Debug leaked the plaintext credential: {shown}"
            );
            assert!(
                shown.contains("<redacted>"),
                "EmailProvider Debug must render the credential as <redacted>: {shown}"
            );
        }
    }

    /// The `secret_reveal` un-seal at the send boundary must recover the exact
    /// plaintext (proving the seal is not lossy) — the positive counterpart to
    /// the leak test. This is the ONLY path that recovers the plaintext.
    #[test]
    fn send_boundary_reveal_recovers_the_credential() {
        let sealed = crate::secret::secret_from_string(CRED_MARKER.to_owned());
        assert_eq!(crate::secret::secret_reveal(sealed), CRED_MARKER);
    }

    // ── EmailAddress typed parse boundary tests ──────────────────────────────

    /// `parseAddress` returns `Just` for a structurally valid address.
    #[test]
    fn email_address_parse_valid_returns_just() {
        let result = email_address_parse("user@example.com".to_string());
        assert!(
            matches!(result, crate::core::IpeMaybe::Just(_)),
            "valid email must parse to Just"
        );
    }

    /// `parseAddress` returns `Nothing` for an invalid address — never a silent accept.
    #[test]
    fn email_address_parse_invalid_returns_nothing() {
        for bad in &[
            "not-an-email",
            "@no-user",
            "no-at-sign",
            "spaces in@address.com",
            "",
            "missing@",
        ] {
            let result = email_address_parse((*bad).to_string());
            assert!(
                matches!(result, crate::core::IpeMaybe::Nothing),
                "invalid address {:?} must parse to Nothing, got Just",
                bad
            );
        }
    }

    /// `addressToString` is a left-inverse of `parseAddress` for valid addresses.
    #[test]
    fn email_address_to_string_roundtrip() {
        let addr_str = "user@example.com".to_string();
        let parsed = match email_address_parse(addr_str.clone()) {
            crate::core::IpeMaybe::Just(a) => a,
            crate::core::IpeMaybe::Nothing => panic!("valid address should parse"),
        };
        assert_eq!(email_address_to_string(parsed), addr_str);
    }

    #[test]
    fn civil_from_days_epoch() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        // Day 18628 after epoch = Jan 1 of the year the fixture uses.
        assert_eq!(civil_from_days(18628), (2021, 1, 1));
    }

    // ── Bytes content field fidelity tests ──────────────────────────────────

    /// `EmailAttachment.content` is `Vec<u8>`: non-UTF-8 bytes that would be
    /// corrupted by a `String` bridge must survive the pipeline byte-for-byte.
    ///
    /// A `String`-typed `content` field would require `.as_bytes()` or
    /// `.into_bytes()` at every provider boundary; the pre-migration code did
    /// exactly that.  These bytes — `0x9e 0xfe`, invalid UTF-8 — would round-trip
    /// correctly through base64 encoding but are representative of the class of
    /// payloads that a `String` field would silently reject (e.g. via a lossy
    /// UTF-8 decode truncating or replacing invalid sequences).
    #[test]
    fn attachment_content_bytes_roundtrip_non_utf8() {
        // 0x9e and 0xfe are not valid UTF-8 start bytes (not representable in a
        // Rust `String`).  They must flow through the `content: Vec<u8>` field
        // without any UTF-8 validation step.
        let non_utf8: Vec<u8> = vec![0x9e, 0xfe, 0x00, 0xff, 0x80];
        let att = EmailAttachment {
            filename: "binary.bin".to_string(),
            mimeType: "application/octet-stream".to_string(),
            content: non_utf8.clone(),
        };
        // The bytes must be retrievable from the field unchanged.
        assert_eq!(
            att.content, non_utf8,
            "non-UTF-8 bytes must survive the Vec<u8> content field unchanged"
        );
        // The base64 encoding the provider paths emit must decode back to the
        // original bytes — proving the pipeline is lossless end-to-end.
        let b64 = B64.encode(&att.content);
        let decoded = B64.decode(&b64).expect("base64 decode must succeed");
        assert_eq!(
            decoded, non_utf8,
            "non-UTF-8 bytes must survive base64 encode/decode without corruption"
        );
    }

    /// Full byte range (0x00–0xFF) survives the `content: Vec<u8>` field.
    #[test]
    fn attachment_content_bytes_full_range_roundtrip() {
        let all_bytes: Vec<u8> = (0u8..=255u8).collect();
        let att = EmailAttachment {
            filename: "all.bin".to_string(),
            mimeType: "application/octet-stream".to_string(),
            content: all_bytes.clone(),
        };
        assert_eq!(att.content, all_bytes);
        let b64 = B64.encode(&att.content);
        let decoded = B64.decode(&b64).expect("base64 decode");
        assert_eq!(
            decoded, all_bytes,
            "all 256 byte values must survive the pipeline"
        );
    }

    // ── SMTP SSRF guard tests ────────────────────────────────────────────────

    /// A helper that exercises only the SSRF gate on a synthetic `SmtpConfig`,
    /// bypassing the actual SMTP dial.  The guard must fire before
    /// `builder_dangerous` is reached, so the error text identifies the
    /// SSRF block string, not a connection / TLS error.
    async fn smtp_ssrf_result(host: &str) -> IpeResult<String, String> {
        // Construct a minimal SmtpConfig with an in-range port (25) so the
        // port-range check passes and only the SSRF gate is the discriminator.
        let cfg = SmtpConfig {
            host: host.to_string(),
            port: 25,
            user: String::new(),
            pass: crate::secret::secret_from_string(String::new()),
        };
        // VettedDial::for_configured_host mirrors the guard in email_send_smtp exactly.
        // We test at this layer rather than driving the full send so the test
        // dials nothing (IP literals are decided without a lookup).
        let port_u16 = u16::try_from(cfg.port).unwrap_or(25);
        let configured = crate::ssrf::ConfiguredHost::from_config(cfg.host.clone());
        match crate::ssrf::VettedDial::for_configured_host(&configured, port_u16).await {
            Err(e) => IpeResult::Err(format!("email.send/Smtp: {e}")),
            Ok(_) => IpeResult::Ok("gate-passed".into()),
        }
    }

    #[tokio::test]
    async fn smtp_ssrf_blocks_loopback_when_deny_private_on() {
        crate::system::locked_set_var("IPE_HTTP_DENY_PRIVATE", "1");
        let r = smtp_ssrf_result("127.0.0.1").await;
        assert!(
            matches!(r, IpeResult::Err(ref e) if e.contains("blocked")),
            "loopback SMTP host must be blocked: {r:?}"
        );
        crate::system::locked_remove_var("IPE_HTTP_DENY_PRIVATE");
    }

    #[tokio::test]
    async fn smtp_ssrf_blocks_link_local_when_deny_private_on() {
        crate::system::locked_set_var("IPE_HTTP_DENY_PRIVATE", "1");
        let r = smtp_ssrf_result("169.254.169.254").await;
        assert!(
            matches!(r, IpeResult::Err(ref e) if e.contains("blocked")),
            "link-local SMTP host must be blocked: {r:?}"
        );
        crate::system::locked_remove_var("IPE_HTTP_DENY_PRIVATE");
    }

    #[tokio::test]
    async fn smtp_ssrf_error_class_matches_http_path_for_same_private_host() {
        // The SMTP and HTTP (reqwest) paths must return the same error CLASS
        // (both contain "blocked") for the same private host, proving parity.
        crate::system::locked_set_var("IPE_HTTP_DENY_PRIVATE", "1");
        let smtp_err = match smtp_ssrf_result("10.0.0.1").await {
            IpeResult::Err(e) => e,
            IpeResult::Ok(_) => panic!("expected SSRF block for 10.0.0.1"),
        };
        let http_err = crate::http_client::ssrf_apply_with(
            reqwest::Client::builder(),
            "http://10.0.0.1/",
            crate::http_client::RedirectPolicy::NoRedirects,
            crate::ssrf::DialPolicy::DenyPrivate,
            crate::http_client::VettingResolver::system().expect("the default deadline parses"),
        )
        .await
        .err()
        .map(|refusal| refusal.to_string())
        .unwrap_or_default();
        assert!(
            smtp_err.contains("blocked"),
            "SMTP error must contain 'blocked': {smtp_err}"
        );
        assert!(
            http_err.contains("blocked"),
            "HTTP error must contain 'blocked': {http_err}"
        );
        crate::system::locked_remove_var("IPE_HTTP_DENY_PRIVATE");
    }

    #[tokio::test]
    async fn smtp_ssrf_passes_private_when_deny_private_off() {
        crate::system::locked_set_var("IPE_HTTP_DENY_PRIVATE", "0");
        // Guard off: loopback is a pass (dev/relay workflow).
        assert!(
            matches!(smtp_ssrf_result("127.0.0.1").await, IpeResult::Ok(_)),
            "guard off must not block private host"
        );
        crate::system::locked_remove_var("IPE_HTTP_DENY_PRIVATE");
    }
}

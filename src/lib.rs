//! Webhook signature verification for Laravel for Rust.
//!
//! Verifies GitHub, Mailgun, Postmark, Resend (Svix), SendGrid and AWS SNS webhooks, either
//! directly through [`WebhookSignatures::verify`] or with the [`VerifyWebhookSignature`]
//! route middleware, which answers `403` when the signature doesn't hold.

use std::fmt;
use std::str::FromStr;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use laravel::axum::body::{Body, to_bytes};
use laravel::axum::http::{self, HeaderMap, header};
use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;
use laravel::http::client::PendingRequest;
use laravel::http::{Middleware, Next, Request, Response};
use laravel::time::Timestamp;
use ring::{hmac, signature};
use serde_json::{Map, Value};
use x509_cert::Certificate;
use x509_cert::der::{Decode, DecodePem};
use x509_cert::spki::SubjectPublicKeyInfoOwned;

/// Largest body the middleware reads (bytes).
const MAX_BODY: usize = 2 * 1024 * 1024;

/// A supported webhook sender.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Provider {
    /// `X-Hub-Signature-256` (or legacy `X-Hub-Signature`) HMAC. Secret: the webhook secret.
    Github,
    /// HMAC-SHA256 of `timestamp + token`. Secret: the webhook signing key.
    Mailgun,
    /// HTTP basic auth. Secret: `user:password`.
    Postmark,
    /// Svix HMAC-SHA256. Secret: the signing secret (`whsec_...`).
    Resend,
    /// ECDSA P-256 over `timestamp + body`. Secret: the verification key (base64 DER or PEM).
    Sendgrid,
    /// RSA signature checked against the AWS certificate. Secret: the expected `TopicArn`.
    Sns,
}

impl Provider {
    pub const ALL: [Self; 6] = [
        Self::Github,
        Self::Mailgun,
        Self::Postmark,
        Self::Resend,
        Self::Sendgrid,
        Self::Sns,
    ];

    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Github => "github",
            Self::Mailgun => "mailgun",
            Self::Postmark => "postmark",
            Self::Resend => "resend",
            Self::Sendgrid => "sendgrid",
            Self::Sns => "sns",
        }
    }
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// An unknown provider name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnsupportedProvider(pub String);

impl fmt::Display for UnsupportedProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Unsupported webhook signature provider [{}].", self.0)
    }
}

impl std::error::Error for UnsupportedProvider {}

impl FromStr for Provider {
    type Err = UnsupportedProvider;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|provider| provider.name().eq_ignore_ascii_case(name))
            .ok_or_else(|| UnsupportedProvider(name.to_owned()))
    }
}

/// Package config: one secret per provider and the replay windows, in seconds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookSignaturesConfig {
    /// `GITHUB_WEBHOOK_SECRET`.
    pub github: String,
    /// `WEBHOOK_MAILGUN_SIGNING_KEY`.
    pub mailgun: String,
    /// `WEBHOOK_POSTMARK_BASIC_AUTH` (`user:password`).
    pub postmark: String,
    /// `WEBHOOK_RESEND_SECRET`.
    pub resend: String,
    /// `WEBHOOK_SENDGRID_VERIFICATION_KEY`.
    pub sendgrid: String,
    /// `WEBHOOK_SNS_TOPIC_ARN`.
    pub sns: String,
    /// Replay window for timestamped providers. Default 300.
    pub tolerance: u64,
    /// Replay window for SNS. Default 3600 (AWS's recommendation).
    pub sns_tolerance: u64,
}

impl Default for WebhookSignaturesConfig {
    fn default() -> Self {
        Self {
            github: String::new(),
            mailgun: String::new(),
            postmark: String::new(),
            resend: String::new(),
            sendgrid: String::new(),
            sns: String::new(),
            tolerance: 300,
            sns_tolerance: 3600,
        }
    }
}

impl WebhookSignaturesConfig {
    #[must_use]
    pub fn secret(&self, provider: Provider) -> &str {
        match provider {
            Provider::Github => &self.github,
            Provider::Mailgun => &self.mailgun,
            Provider::Postmark => &self.postmark,
            Provider::Resend => &self.resend,
            Provider::Sendgrid => &self.sendgrid,
            Provider::Sns => &self.sns,
        }
    }

    #[must_use]
    pub const fn tolerance(&self, provider: Provider) -> u64 {
        match provider {
            Provider::Sns => self.sns_tolerance,
            _ => self.tolerance,
        }
    }
}

/// What a verifier sees of the request: its headers and raw body.
#[derive(Debug, Clone, Copy)]
pub struct Webhook<'a> {
    pub headers: &'a HeaderMap,
    pub body: &'a [u8],
}

impl Webhook<'_> {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .filter(|value| !value.is_empty())
    }

    /// The body as a JSON object, or as a form (`a=1&b=2`).
    fn input(&self) -> Option<Map<String, Value>> {
        if let Ok(Value::Object(map)) = serde_json::from_slice(self.body) {
            return Some(map);
        }
        let pairs: Vec<(String, String)> = serde_urlencoded::from_bytes(self.body).ok()?;
        let map: Map<String, Value> = pairs
            .into_iter()
            .map(|(key, value)| (key, Value::String(value)))
            .collect();
        (!map.is_empty()).then_some(map)
    }
}

/// Verifies webhooks against the configured secrets.
#[derive(Debug, Clone, Default)]
pub struct WebhookSignatures {
    config: WebhookSignaturesConfig,
}

impl WebhookSignatures {
    #[must_use]
    pub fn new(config: WebhookSignaturesConfig) -> Self {
        Self { config }
    }

    /// Whether `webhook` was signed by `provider`, using the configured secret. An empty secret
    /// always fails (fail closed).
    pub async fn verify(&self, provider: Provider, webhook: Webhook<'_>) -> bool {
        self.verify_with(provider, webhook, self.config.secret(provider))
            .await
    }

    /// Same as [`verify`](Self::verify), with an explicit secret.
    pub async fn verify_with(
        &self,
        provider: Provider,
        webhook: Webhook<'_>,
        secret: &str,
    ) -> bool {
        if secret.is_empty() {
            return false;
        }
        let tolerance = self.config.tolerance(provider);
        match provider {
            Provider::Github => github(webhook, secret),
            Provider::Mailgun => mailgun(webhook, secret, tolerance),
            Provider::Postmark => postmark(webhook, secret),
            Provider::Resend => resend(webhook, secret, tolerance),
            Provider::Sendgrid => sendgrid(webhook, secret),
            Provider::Sns => sns(webhook, secret, tolerance).await,
        }
    }
}

fn fresh(timestamp: i64, tolerance: u64) -> bool {
    Timestamp::now().as_second().abs_diff(timestamp) <= tolerance
}

fn hmac_matches(algorithm: hmac::Algorithm, key: &[u8], data: &[u8], tag: &[u8]) -> bool {
    hmac::verify(&hmac::Key::new(algorithm, key), data, tag).is_ok()
}

fn github(webhook: Webhook<'_>, secret: &str) -> bool {
    let (signature, prefix, algorithm) = if let Some(sig) = webhook.header("x-hub-signature-256") {
        (sig, "sha256=", hmac::HMAC_SHA256)
    } else if let Some(sig) = webhook.header("x-hub-signature") {
        (sig, "sha1=", hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY)
    } else {
        return false;
    };
    signature
        .strip_prefix(prefix)
        .and_then(|hex| hex::decode(hex).ok())
        .is_some_and(|tag| hmac_matches(algorithm, secret.as_bytes(), webhook.body, &tag))
}

fn scalar(value: Option<&Value>) -> Option<String> {
    match value? {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    }
}

fn mailgun(webhook: Webhook<'_>, secret: &str, tolerance: u64) -> bool {
    let Some(input) = webhook.input() else {
        return false;
    };
    // Event webhooks nest the fields in `signature`; legacy routes post them at the top level.
    let (timestamp, token, provided) = match input.get("signature") {
        Some(Value::Object(nested)) => (
            scalar(nested.get("timestamp")),
            scalar(nested.get("token")),
            scalar(nested.get("signature")),
        ),
        other => (
            scalar(input.get("timestamp")),
            scalar(input.get("token")),
            scalar(other),
        ),
    };
    let (Some(timestamp), Some(token), Some(provided)) = (timestamp, token, provided) else {
        return false;
    };
    let Ok(seconds) = timestamp.parse::<i64>() else {
        return false;
    };
    if !fresh(seconds, tolerance) {
        return false;
    }
    hex::decode(provided).is_ok_and(|tag| {
        hmac_matches(
            hmac::HMAC_SHA256,
            secret.as_bytes(),
            format!("{timestamp}{token}").as_bytes(),
            &tag,
        )
    })
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    // ponytail: HMAC both sides with a throwaway key = constant-time compare without a new dep.
    let key = hmac::Key::new(hmac::HMAC_SHA256, b"webhook-signatures");
    hmac::verify(&key, a, hmac::sign(&key, b).as_ref()).is_ok()
}

fn postmark(webhook: Webhook<'_>, secret: &str) -> bool {
    let Some((user, pass)) = secret.split_once(':') else {
        return false;
    };
    if user.is_empty() || pass.is_empty() {
        return false;
    }
    let Some(credentials) = webhook
        .header(header::AUTHORIZATION.as_str())
        .and_then(|value| value.strip_prefix("Basic "))
        .and_then(|encoded| BASE64.decode(encoded.trim()).ok())
        .and_then(|decoded| String::from_utf8(decoded).ok())
    else {
        return false;
    };
    let Some((given_user, given_pass)) = credentials.split_once(':') else {
        return false;
    };
    // Both compared, so timing doesn't tell which one failed.
    let user_ok = constant_eq(user.as_bytes(), given_user.as_bytes());
    let pass_ok = constant_eq(pass.as_bytes(), given_pass.as_bytes());
    !given_user.is_empty() && !given_pass.is_empty() && user_ok && pass_ok
}

fn resend(webhook: Webhook<'_>, secret: &str, tolerance: u64) -> bool {
    let (Some(id), Some(timestamp), Some(signatures)) = (
        webhook.header("svix-id"),
        webhook.header("svix-timestamp"),
        webhook.header("svix-signature"),
    ) else {
        return false;
    };
    let Ok(seconds) = timestamp.parse::<i64>() else {
        return false;
    };
    if !fresh(seconds, tolerance) {
        return false;
    }
    let key = secret.strip_prefix("whsec_").unwrap_or(secret);
    let Some(key) = BASE64.decode(key).ok().filter(|key| !key.is_empty()) else {
        return false;
    };
    let mut signed = format!("{id}.{timestamp}.").into_bytes();
    signed.extend_from_slice(webhook.body);

    // `v1,<base64> v1,<base64>`: any entry may match.
    signatures.split(' ').any(|entry| {
        let value = entry.split_once(',').map_or(entry, |(_, value)| value);
        BASE64
            .decode(value)
            .is_ok_and(|tag| hmac_matches(hmac::HMAC_SHA256, &key, &signed, &tag))
    })
}

/// A SubjectPublicKeyInfo from PEM or bare base64 DER → its raw key bytes.
fn public_key(key: &str) -> Option<Vec<u8>> {
    let key = key.trim();
    let spki = if key.contains("-----BEGIN") {
        SubjectPublicKeyInfoOwned::from_pem(key).ok()?
    } else {
        SubjectPublicKeyInfoOwned::from_der(&BASE64.decode(key).ok()?).ok()?
    };
    Some(spki.subject_public_key.raw_bytes().to_vec())
}

fn sendgrid(webhook: Webhook<'_>, secret: &str) -> bool {
    let (Some(signature), Some(timestamp)) = (
        webhook.header("x-twilio-email-event-webhook-signature"),
        webhook.header("x-twilio-email-event-webhook-timestamp"),
    ) else {
        return false;
    };
    let (Some(key), Ok(signature)) = (public_key(secret), BASE64.decode(signature)) else {
        return false;
    };
    let mut signed = timestamp.as_bytes().to_vec();
    signed.extend_from_slice(webhook.body);
    signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, key)
        .verify(&signed, &signature)
        .is_ok()
}

/// `https://sns.<region>.amazonaws.com[.cn]/...` only.
fn valid_cert_url(url: &str) -> bool {
    let Some(rest) = url
        .get(..8)
        .filter(|scheme| scheme.eq_ignore_ascii_case("https://"))
    else {
        return false;
    };
    let host = url[rest.len()..]
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let region = host
        .strip_prefix("sns.")
        .and_then(|host| {
            host.strip_suffix(".amazonaws.com")
                .or_else(|| host.strip_suffix(".amazonaws.com.cn"))
        })
        .unwrap_or_default();
    !region.is_empty()
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The string SNS signs, field by field in the documented order.
fn canonical(payload: &Map<String, Value>) -> Option<String> {
    let fields: &[&str] = match payload.get("Type")?.as_str()? {
        "Notification" if payload.contains_key("Subject") => &[
            "Message",
            "MessageId",
            "Subject",
            "Timestamp",
            "TopicArn",
            "Type",
        ],
        "Notification" => &["Message", "MessageId", "Timestamp", "TopicArn", "Type"],
        "SubscriptionConfirmation" | "UnsubscribeConfirmation" => &[
            "Message",
            "MessageId",
            "SubscribeURL",
            "Timestamp",
            "Token",
            "TopicArn",
            "Type",
        ],
        _ => return None,
    };
    let mut canonical = String::new();
    for field in fields {
        let value = payload.get(*field)?.as_str()?;
        canonical.push_str(&format!("{field}\n{value}\n"));
    }
    Some(canonical)
}

async fn sns(webhook: Webhook<'_>, topic_arn: &str, tolerance: u64) -> bool {
    let Some(payload) = webhook.input() else {
        return false;
    };
    let text = |field: &str| {
        payload
            .get(field)
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
    };
    let required = [
        "Type",
        "Signature",
        "SignatureVersion",
        "SigningCertURL",
        "MessageId",
        "TopicArn",
        "Timestamp",
    ];
    if required.iter().any(|field| text(field).is_none()) {
        return false;
    }
    let (Some(arn), Some(sent_at), Some(cert_url), Some(signature), Some(version)) = (
        text("TopicArn"),
        text("Timestamp"),
        text("SigningCertURL"),
        text("Signature"),
        text("SignatureVersion"),
    ) else {
        return false;
    };
    // Pin the message to the configured topic.
    if !constant_eq(arn.as_bytes(), topic_arn.as_bytes()) {
        return false;
    }
    let Ok(sent_at) = sent_at.parse::<Timestamp>() else {
        return false;
    };
    if !fresh(sent_at.as_second(), tolerance) || !valid_cert_url(cert_url) {
        return false;
    }
    let (Some(canonical), Ok(signature)) = (canonical(&payload), BASE64.decode(signature)) else {
        return false;
    };

    // ponytail: certificate fetched per message; cache it by URL if SNS volume is high.
    let Ok(response) = PendingRequest::new().get(cert_url).send().await else {
        return false;
    };
    if response.failed() {
        return false;
    }
    let Ok(certificate) = Certificate::from_pem(response.text().as_bytes()) else {
        return false;
    };
    let key = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes();
    // SignatureVersion 1 = SHA1, 2 = SHA256.
    let algorithm = if version == "2" {
        &signature::RSA_PKCS1_2048_8192_SHA256
    } else {
        &signature::RSA_PKCS1_2048_8192_SHA1_FOR_LEGACY_USE_ONLY
    };
    signature::UnparsedPublicKey::new(algorithm, key)
        .verify(canonical.as_bytes(), &signature)
        .is_ok()
}

/// Route middleware: `403 Invalid webhook signature.` unless the request is signed by `provider`.
///
/// ```ignore
/// route.post("/webhooks/github", github_webhook)
///     .middleware(VerifyWebhookSignature::new(Provider::Github));
/// ```
#[derive(Debug, Clone, Copy)]
pub struct VerifyWebhookSignature {
    provider: Provider,
}

impl VerifyWebhookSignature {
    #[must_use]
    pub const fn new(provider: Provider) -> Self {
        Self { provider }
    }
}

impl Middleware for VerifyWebhookSignature {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let (parts, body) = request.into_http().into_parts();
        let bytes = to_bytes(body, MAX_BODY)
            .await
            .map_err(|_| laravel::abort(413))?;
        let config = laravel::config::config()
            .section::<WebhookSignaturesConfig>()
            .clone();
        let webhook = Webhook {
            headers: &parts.headers,
            body: &bytes,
        };
        if !WebhookSignatures::new(config)
            .verify(self.provider, webhook)
            .await
        {
            return Err(laravel::abort_with(403, "Invalid webhook signature."));
        }
        let request = Request::from_http(http::Request::from_parts(parts, Body::from(bytes)));
        Ok(next.run(request).await)
    }
}

/// Reads the provider secrets from env and registers a shared [`WebhookSignatures`].
pub struct WebhookSignaturesServiceProvider;

impl ServiceProvider for WebhookSignaturesServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        let var = |key: &str| env.get::<String>(key).unwrap_or_default();
        config.set(WebhookSignaturesConfig {
            github: var("GITHUB_WEBHOOK_SECRET"),
            mailgun: var("WEBHOOK_MAILGUN_SIGNING_KEY"),
            postmark: var("WEBHOOK_POSTMARK_BASIC_AUTH"),
            resend: var("WEBHOOK_RESEND_SECRET"),
            sendgrid: var("WEBHOOK_SENDGRID_VERIFICATION_KEY"),
            sns: var("WEBHOOK_SNS_TOPIC_ARN"),
            ..WebhookSignaturesConfig::default()
        });
    }

    fn register(&self, app: &mut Registrar) {
        let config = app.config().section::<WebhookSignaturesConfig>().clone();
        app.instance(WebhookSignatures::new(config));
    }
}

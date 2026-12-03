![Laravel Rust Webhook Signatures](banners/laravel-rust-webhook-signatures.png)

# Laravel Rust Webhook Signatures

[![Release](https://img.shields.io/github/v/release/jeffersongoncalves/laravel-rust-webhook-signatures?style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-webhook-signatures/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/jeffersongoncalves/laravel-rust-webhook-signatures/tests.yml?branch=main&label=tests&style=flat-square)](https://github.com/jeffersongoncalves/laravel-rust-webhook-signatures/actions/workflows/tests.yml)
[![License](https://img.shields.io/github/license/jeffersongoncalves/laravel-rust-webhook-signatures?style=flat-square)](LICENSE.md)

Webhook signature verification for [Laravel for Rust](https://laravel.com/rust):

| Provider | Scheme | Secret |
|---|---|---|
| `Github` | HMAC-SHA256 `X-Hub-Signature-256` (legacy SHA1 `X-Hub-Signature`) | webhook secret |
| `Mailgun` | HMAC-SHA256 of `timestamp + token`, nested `signature` object or top-level fields | signing key |
| `Postmark` | HTTP basic auth | `user:password` |
| `Resend` | Svix HMAC-SHA256 (`svix-id`/`svix-timestamp`/`svix-signature`) | `whsec_...` |
| `Sendgrid` | ECDSA P-256 over `timestamp + body` | verification key (base64 DER or PEM) |
| `Sns` | RSA (SHA1 v1 / SHA256 v2) against the AWS certificate | expected `TopicArn` |

Timestamped providers reject replays outside the tolerance window. An empty secret always fails.

Rust port of [jeffersongoncalves/laravel-webhook-signatures](https://github.com/jeffersongoncalves/laravel-webhook-signatures).

> Laravel for Rust is in beta (0.x). This crate follows it and may break with it until 1.0.

## Installation

```toml
[dependencies]
laravel-rust-webhook-signatures = { git = "https://github.com/jeffersongoncalves/laravel-rust-webhook-signatures" }
```

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_rust_webhook_signatures::WebhookSignaturesServiceProvider);
    })
```

## Configuration

| Env | Provider |
|---|---|
| `GITHUB_WEBHOOK_SECRET` | `Github` |
| `WEBHOOK_MAILGUN_SIGNING_KEY` | `Mailgun` |
| `WEBHOOK_POSTMARK_BASIC_AUTH` | `Postmark` (`user:password`) |
| `WEBHOOK_RESEND_SECRET` | `Resend` |
| `WEBHOOK_SENDGRID_VERIFICATION_KEY` | `Sendgrid` |
| `WEBHOOK_SNS_TOPIC_ARN` | `Sns` |

Tolerance: 300 seconds, 3600 for SNS (`WebhookSignaturesConfig::tolerance` / `sns_tolerance`).

## Usage

Middleware: register webhook routes outside the `web` group (no CSRF) and guard them:

```rust
use laravel_rust_webhook_signatures::{Provider, VerifyWebhookSignature};

.with_routing(|routing, _| {
    routing.routes(|route| {
        route.post("/webhooks/github", github_webhook)
            .middleware(VerifyWebhookSignature::new(Provider::Github));
    });
})
```

A bad signature gets `403 Invalid webhook signature.`; the handler still reads the body as usual.

Manually:

```rust
use laravel::container::Inject;
use laravel_rust_webhook_signatures::{Provider, Webhook, WebhookSignatures};

async fn check(signatures: Inject<WebhookSignatures>, headers: &HeaderMap, body: &[u8]) -> bool {
    let provider: Provider = "mailgun".parse().unwrap();
    signatures.verify(provider, Webhook { headers, body }).await
    // or verify_with(provider, webhook, "explicit-secret")
}
```

Notes:

- Mailgun fields are read from a JSON or `application/x-www-form-urlencoded` body; multipart legacy routes aren't parsed.
- SNS downloads the certificate from `SigningCertURL` (only `https://sns.<region>.amazonaws.com[.cn]`) on every message, after the topic, timestamp and URL checks pass.
- Custom providers (`extend` in PHP): verify in your own middleware.

## Testing

```bash
cargo test
```

## License

The MIT License (MIT). See [LICENSE](LICENSE.md).

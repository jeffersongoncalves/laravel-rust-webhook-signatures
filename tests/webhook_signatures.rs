use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use laravel::Application;
use laravel::axum::http::{HeaderMap, HeaderValue};
use laravel::config::Env;
use laravel::http::client;
use laravel::testing::MakesHttpRequests;
use laravel::time::Timestamp;
use laravel_rust_webhook_signatures::{
    Provider, VerifyWebhookSignature, Webhook, WebhookSignatures, WebhookSignaturesConfig,
};
use ring::hmac;
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, KeyPair};
use serde_json::json;

fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
    pairs
        .iter()
        .map(|(name, value)| (*name, HeaderValue::from_str(value).unwrap()))
        .map(|(name, value)| (name.parse().unwrap(), value))
        .collect()
}

fn hmac_hex(algorithm: hmac::Algorithm, key: &[u8], data: &[u8]) -> String {
    hex::encode(hmac::sign(&hmac::Key::new(algorithm, key), data))
}

fn now() -> String {
    Timestamp::now().as_second().to_string()
}

fn manager() -> WebhookSignatures {
    WebhookSignatures::new(WebhookSignaturesConfig {
        github: "gh".into(),
        mailgun: "mg".into(),
        postmark: "user:pass".into(),
        resend: format!("whsec_{}", BASE64.encode(b"resend-key")),
        sns: "arn:aws:sns:us-east-1:1:topic".into(),
        ..WebhookSignaturesConfig::default()
    })
}

#[tokio::test]
async fn github_and_mailgun_hmac() {
    let ws = manager();
    let body = br#"{"zen":"hi"}"#;
    let good = headers(&[(
        "x-hub-signature-256",
        &format!("sha256={}", hmac_hex(hmac::HMAC_SHA256, b"gh", body)),
    )]);
    assert!(
        ws.verify(
            Provider::Github,
            Webhook {
                headers: &good,
                body
            }
        )
        .await
    );
    let legacy = headers(&[(
        "x-hub-signature",
        &format!(
            "sha1={}",
            hmac_hex(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, b"gh", body)
        ),
    )]);
    assert!(
        ws.verify(
            Provider::Github,
            Webhook {
                headers: &legacy,
                body
            }
        )
        .await
    );
    let tampered = Webhook {
        headers: &good,
        body: b"{}",
    };
    assert!(!ws.verify(Provider::Github, tampered).await);
    assert!(
        !WebhookSignatures::default()
            .verify(
                Provider::Github,
                Webhook {
                    headers: &good,
                    body
                }
            )
            .await,
        "an empty secret fails closed"
    );

    let ts = now();
    let sig = hmac_hex(hmac::HMAC_SHA256, b"mg", format!("{ts}tok").as_bytes());
    let none = HeaderMap::new();
    let nested =
        json!({ "signature": { "timestamp": ts, "token": "tok", "signature": sig } }).to_string();
    assert!(
        ws.verify(
            Provider::Mailgun,
            Webhook {
                headers: &none,
                body: nested.as_bytes()
            }
        )
        .await
    );
    let form = format!("timestamp={ts}&token=tok&signature={sig}");
    assert!(
        ws.verify(
            Provider::Mailgun,
            Webhook {
                headers: &none,
                body: form.as_bytes()
            }
        )
        .await
    );
    let stale = "1000";
    let old_sig = hmac_hex(hmac::HMAC_SHA256, b"mg", format!("{stale}tok").as_bytes());
    let old = format!("timestamp={stale}&token=tok&signature={old_sig}");
    assert!(
        !ws.verify(
            Provider::Mailgun,
            Webhook {
                headers: &none,
                body: old.as_bytes()
            }
        )
        .await
    );
}

#[tokio::test]
async fn postmark_resend_and_sendgrid() {
    let ws = manager();
    let auth = headers(&[(
        "authorization",
        &format!("Basic {}", BASE64.encode("user:pass")),
    )]);
    assert!(
        ws.verify(
            Provider::Postmark,
            Webhook {
                headers: &auth,
                body: b""
            }
        )
        .await
    );
    let wrong = headers(&[(
        "authorization",
        &format!("Basic {}", BASE64.encode("user:nope")),
    )]);
    assert!(
        !ws.verify(
            Provider::Postmark,
            Webhook {
                headers: &wrong,
                body: b""
            }
        )
        .await
    );

    let body = br#"{"type":"email.sent"}"#;
    let ts = now();
    let mut signed = format!("msg_1.{ts}.").into_bytes();
    signed.extend_from_slice(body);
    let tag = BASE64.encode(hmac::sign(
        &hmac::Key::new(hmac::HMAC_SHA256, b"resend-key"),
        &signed,
    ));
    let svix = headers(&[
        ("svix-id", "msg_1"),
        ("svix-timestamp", &ts),
        ("svix-signature", &format!("v1,bogus v1,{tag}")),
    ]);
    assert!(
        ws.verify(
            Provider::Resend,
            Webhook {
                headers: &svix,
                body
            }
        )
        .await
    );

    // SendGrid: ECDSA P-256; the secret is the base64 SubjectPublicKeyInfo DER.
    let rng = SystemRandom::new();
    let pkcs8 =
        EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(
        &signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        pkcs8.as_ref(),
        &rng,
    )
    .unwrap();
    let mut spki = hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
    spki.extend_from_slice(pair.public_key().as_ref());
    let mut payload = ts.clone().into_bytes();
    payload.extend_from_slice(body);
    let sig = BASE64.encode(pair.sign(&rng, &payload).unwrap());
    let grid = headers(&[
        ("x-twilio-email-event-webhook-signature", &sig),
        ("x-twilio-email-event-webhook-timestamp", &ts),
    ]);
    let webhook = Webhook {
        headers: &grid,
        body,
    };
    assert!(
        ws.verify_with(Provider::Sendgrid, webhook, &BASE64.encode(&spki))
            .await
    );
    assert!(
        !ws.verify_with(
            Provider::Sendgrid,
            Webhook {
                headers: &grid,
                body: b"x"
            },
            &BASE64.encode(&spki)
        )
        .await
    );
}

#[tokio::test]
async fn sns_rejects_before_fetching() {
    Application::configure()
        .replace_env(Env::default())
        .create()
        .scope(async || {
            let http = client::fake().with("*", "not a certificate");
            let ws = manager();
            let none = HeaderMap::new();
            let message = |arn: &str, cert: &str| {
                json!({
                    "Type": "Notification", "MessageId": "m1", "TopicArn": arn,
                    "Message": "hi", "Timestamp": Timestamp::now().to_string(),
                    "SignatureVersion": "1", "Signature": BASE64.encode(b"sig"),
                    "SigningCertURL": cert,
                })
                .to_string()
            };
            let aws = "https://sns.us-east-1.amazonaws.com/cert.pem";
            let other_topic = message("arn:aws:sns:us-east-1:1:other", aws);
            assert!(
                !ws.verify(
                    Provider::Sns,
                    Webhook {
                        headers: &none,
                        body: other_topic.as_bytes()
                    }
                )
                .await
            );
            let evil_cert = message(
                "arn:aws:sns:us-east-1:1:topic",
                "https://evil.test/cert.pem",
            );
            assert!(
                !ws.verify(
                    Provider::Sns,
                    Webhook {
                        headers: &none,
                        body: evil_cert.as_bytes()
                    }
                )
                .await
            );
            assert!(http.sent().is_empty(), "no certificate fetched");

            let valid_shape = message("arn:aws:sns:us-east-1:1:topic", aws);
            assert!(
                !ws.verify(
                    Provider::Sns,
                    Webhook {
                        headers: &none,
                        body: valid_shape.as_bytes()
                    }
                )
                .await
            );
            assert_eq!(http.sent()[0].url(), aws);
        })
        .await;
}

async fn echo(body: String) -> String {
    body
}

#[tokio::test]
async fn middleware_guards_routes() {
    let app = Application::configure()
        .replace_env(Env::from_iter([
            ("APP_ENV", "testing"),
            (
                "APP_KEY",
                "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            ),
            ("GITHUB_WEBHOOK_SECRET", "gh"),
        ]))
        .with_providers(|providers| {
            providers.add(laravel_rust_webhook_signatures::WebhookSignaturesServiceProvider);
        })
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route
                    .post("/hook", echo)
                    .middleware(VerifyWebhookSignature::new(Provider::Github));
            });
        })
        .create();

    let body = r#"{"action":"opened"}"#;
    let sig = format!(
        "sha256={}",
        hmac_hex(hmac::HMAC_SHA256, b"gh", body.as_bytes())
    );
    let response = app
        .post("/hook")
        .header("content-type", "application/json")
        .header("x-hub-signature-256", &sig)
        .body(body)
        .await;
    response.assert_status(200);
    assert_eq!(response.text(), body, "the handler still reads the body");

    app.post("/hook")
        .header("x-hub-signature-256", "sha256=00")
        .body(body)
        .await
        .assert_status(403);
}

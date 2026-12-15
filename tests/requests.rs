//! Guarded requests against a local server: pinning, redirects, caps and failures.

mod common;

use std::time::Duration;

use common::{Answer, Server, local_fake, local_policy, ok, redirect};
use laravel::testing::prelude::*;
use safe_fetch_for_rust_laravel::{GuardedRequest, Reason, RedirectPolicy, SafeFetchError, TRUNCATED_HEADER, Via};

fn reason(error: &SafeFetchError) -> Option<Reason> {
    error.reason()
}

#[laravel::test(app = common::create)]
async fn a_request_reaches_the_vetted_address_with_its_headers(app: Application) -> laravel::Result<()> {
    let fake = local_fake(&app);
    let server = Server::start(vec![("/hello", ok("hi there"))]).await;

    let response = GuardedRequest::post(server.url("/hello"))
        .policy(local_policy())
        .token("secret")
        .accept("text/plain")
        .json(&serde_json::json!({"a": 1}))
        .send()
        .await?;
    assert!(response.successful());
    assert_eq!(response.text(), "hi there");
    assert_eq!(response.header("content-type"), Some("text/plain"));
    assert_eq!(response.url(), server.url("/hello"));
    assert!(!response.truncated());

    let seen = server.seen();
    assert_eq!(seen[0].method, "POST");
    assert_eq!(seen[0].headers["authorization"], "Bearer secret");
    assert_eq!(seen[0].headers["host"], format!("local.test:{}", server.port));
    assert_eq!(seen[0].body, br#"{"a":1}"#);
    fake.assert_guarded_request_sent_where(|vetted| vetted.host() == "local.test");
    fake.assert_vetted_where(|vet| vet.via == Via::Request);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_default_policy_refuses_the_loopback_server(app: Application) -> laravel::Result<()> {
    let fake = local_fake(&app);
    let server = Server::start(vec![("/", ok("never"))]).await;
    let error = GuardedRequest::get(server.url("/"))
        .policy(safe_fetch_for_rust_laravel::DestinationPolicy::new().allow_http())
        .send()
        .await
        .expect_err("refused");
    assert_eq!(reason(&error), Some(Reason::Blocked));
    assert!(server.seen().is_empty());
    fake.assert_refused(&server.url("/"), Some(Reason::Blocked));
    Ok(())
}

fn redirecting(port: u16) -> Vec<(String, Answer)> {
    let other = format!("http://other.test:{port}");
    vec![
        ("/start".to_owned(), redirect(302, "/next")),
        ("/next".to_owned(), redirect(307, &format!("{other}/end"))),
        ("/end".to_owned(), ok("arrived")),
        ("/metadata".to_owned(), redirect(302, "http://169.254.169.254/latest")),
        ("/loop".to_owned(), redirect(302, "/loop")),
        ("/post".to_owned(), redirect(303, "/end")),
        ("/keep".to_owned(), redirect(307, "/end")),
        ("/secure".to_owned(), redirect(302, "https://local.test/x")),
    ]
}

fn following(max: u8) -> safe_fetch_for_rust_laravel::DestinationPolicy {
    let redirects = RedirectPolicy::method_preserving(max, ["X-Trace"])
        .and_then(|redirects| redirects.with_statuses([301, 302, 303, 307, 308]))
        .unwrap();
    local_policy().redirects(redirects)
}

#[laravel::test(app = common::create)]
async fn every_redirect_hop_is_vetted_again(app: Application) -> laravel::Result<()> {
    let fake = local_fake(&app);
    let server = Server::start_with(redirecting).await;

    let response = GuardedRequest::get(server.url("/start"))
        .policy(following(3))
        .token("secret")
        .header("X-Trace", "t-1")
        .header("X-Other", "dropped")
        .send()
        .await?;
    assert_eq!(response.text(), "arrived");
    assert_eq!(response.url(), server.other("/end"));
    let seen = server.seen();
    assert_eq!(seen.len(), 3);
    // Same origin: everything kept; another origin: credentials dropped, forwarded headers kept.
    assert_eq!(seen[1].headers["authorization"], "Bearer secret");
    assert!(!seen[2].headers.contains_key("authorization"));
    assert!(!seen[2].headers.contains_key("x-other"));
    assert_eq!(seen[2].headers["x-trace"], "t-1");
    fake.assert_vetted(&server.other("/end"));
    fake.dns().assert_looked_up("other.test");

    let error = GuardedRequest::get(server.url("/metadata"))
        .policy(following(3))
        .send()
        .await
        .expect_err("refused");
    assert_eq!(reason(&error), Some(Reason::Blocked));
    fake.assert_refused("http://169.254.169.254/latest", Some(Reason::Blocked));

    let error = GuardedRequest::get(server.url("/loop"))
        .policy(following(2))
        .send()
        .await
        .expect_err("refused");
    assert_eq!(reason(&error), Some(Reason::TooManyRedirects));

    // Not followed: the redirect is the answer.
    let response = GuardedRequest::get(server.url("/start"))
        .policy(local_policy())
        .send()
        .await?;
    assert_eq!(response.status().as_u16(), 302);
    assert_eq!(response.header("location"), Some("/next"));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn redirects_change_the_method_as_browsers_do(app: Application) -> laravel::Result<()> {
    local_fake(&app);
    let server = Server::start_with(redirecting).await;

    GuardedRequest::post(server.url("/post"))
        .policy(following(3))
        .body("x=1", "application/x-www-form-urlencoded")
        .send()
        .await?;
    GuardedRequest::put(server.url("/keep"))
        .policy(following(3))
        .body("x=2", "text/plain")
        .send()
        .await?;
    let seen = server.seen();
    assert_eq!((seen[1].method.as_str(), seen[1].body.as_slice()), ("GET", &b""[..]));
    assert!(!seen[1].headers.contains_key("content-type"));
    assert_eq!((seen[3].method.as_str(), seen[3].body.as_slice()), ("PUT", &b"x=2"[..]));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_response_cap_truncates_and_marks(app: Application) -> laravel::Result<()> {
    local_fake(&app);
    let spoofed = Answer::Plain(
        200,
        vec![(TRUNCATED_HEADER.to_owned(), "1".to_owned())],
        b"short".to_vec(),
    );
    let server = Server::start(vec![("/big", ok("0123456789")), ("/spoofed", spoofed)]).await;
    let policy = local_policy().max_response_bytes(Some(4))?;

    let response = GuardedRequest::get(server.url("/big"))
        .policy(policy.clone())
        .send()
        .await?;
    assert_eq!(response.text(), "0123");
    assert!(response.truncated());
    assert_eq!(response.header(TRUNCATED_HEADER), Some("1"));

    let response = GuardedRequest::get(server.url("/spoofed"))
        .policy(local_policy())
        .send()
        .await?;
    assert!(!response.truncated());

    let error = GuardedRequest::get(server.url("/big"))
        .policy(policy)
        .stream()
        .await
        .expect_err("too large");
    assert_eq!(reason(&error), Some(Reason::TooLarge));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_stream_reads_chunk_by_chunk_within_its_cap(app: Application) -> laravel::Result<()> {
    local_fake(&app);
    let chunks = vec![b"aaaa".to_vec(), b"bbbb".to_vec(), b"cccc".to_vec()];
    let server = Server::start(vec![
        (
            "/slow",
            Answer::Slow(Vec::new(), chunks.clone(), Duration::from_millis(10)),
        ),
        ("/stalled", Answer::Slow(Vec::new(), chunks, Duration::from_millis(400))),
    ])
    .await;

    let mut stream = GuardedRequest::get(server.url("/slow"))
        .policy(local_policy())
        .stream()
        .await?;
    assert!(stream.successful());
    assert_eq!(stream.destination().host(), "local.test");
    let mut body = Vec::new();
    while let Some(chunk) = stream.next_chunk().await? {
        body.extend_from_slice(&chunk);
    }
    assert_eq!(body, b"aaaabbbbcccc");
    assert_eq!(stream.received(), 12);

    let capped = local_policy().max_response_bytes(Some(6))?;
    let mut stream = GuardedRequest::get(server.url("/slow")).policy(capped).stream().await?;
    let mut read = Vec::new();
    let error = loop {
        match stream.next_chunk().await {
            Ok(Some(chunk)) => read.extend_from_slice(&chunk),
            Ok(None) => panic!("the cap was not enforced"),
            Err(error) => break error,
        }
    };
    assert_eq!(read, b"aaaabb");
    assert_eq!(reason(&error), Some(Reason::TooLarge));

    let stream = GuardedRequest::get(server.url("/stalled"))
        .policy(local_policy())
        .read_timeout(Duration::from_millis(100))
        .stream()
        .await?;
    let error = stream.bytes().await.expect_err("idle");
    assert_eq!(reason(&error), Some(Reason::Timeout));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn transport_failures_have_reasons(app: Application) -> laravel::Result<()> {
    let fake = local_fake(&app);
    let server = Server::start(vec![
        ("/garbage", Answer::Garbage),
        (
            "/stalled",
            Answer::Slow(Vec::new(), vec![b"x".to_vec()], Duration::from_secs(5)),
        ),
    ])
    .await;

    let error = GuardedRequest::get(server.url("/garbage"))
        .policy(local_policy())
        .send()
        .await
        .expect_err("protocol");
    assert_eq!(reason(&error), Some(Reason::Protocol));

    let error = GuardedRequest::get(server.url("/stalled"))
        .policy(local_policy())
        .timeout(Duration::from_millis(200))
        .send()
        .await
        .expect_err("timeout");
    assert_eq!(reason(&error), Some(Reason::Timeout));

    // Nothing listens on the port any more.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
    let error = GuardedRequest::get(format!("http://local.test:{closed}/"))
        .policy(local_policy())
        .send()
        .await
        .expect_err("connection");
    assert_eq!(reason(&error), Some(Reason::Connection));
    assert!(error.retryable());

    // A server that answers a TLS handshake with plain text.
    let plain = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let plain_port = plain.local_addr()?.port();
    tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        if let Ok((mut socket, _)) = plain.accept().await {
            let _ = socket
                .write_all(b"HTTP/1.1 400 Bad Request\r\nconnection: close\r\n\r\n")
                .await;
            let _ = socket.shutdown().await;
        }
    });
    let error = GuardedRequest::get(format!("https://local.test:{plain_port}/"))
        .policy(local_policy())
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .expect_err("tls");
    assert_eq!(reason(&error), Some(Reason::Tls), "{error:?}");
    let _ = fake;
    Ok(())
}

#[laravel::test(app = common::create)]
async fn unsafe_input_is_refused_before_any_lookup(app: Application) -> laravel::Result<()> {
    let fake = local_fake(&app);
    let error = GuardedRequest::get("http://local.test/")
        .policy(local_policy())
        .header("Host", "evil.test")
        .send()
        .await
        .expect_err("refused");
    assert!(matches!(
        error,
        SafeFetchError::UnsafeOption {
            option: "headers.Host",
            ..
        }
    ));
    assert_eq!(
        error.to_string(),
        "A guarded request cannot use the [headers.Host] option: the Host header is the vetted host, always."
    );
    let error = GuardedRequest::get("http://local.test/")
        .policy(local_policy())
        .header("bad header", "x")
        .send()
        .await
        .expect_err("invalid");
    assert_eq!(error.to_string(), "The header [bad header] is not a valid header.");
    fake.dns().assert_nothing_looked_up();
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_fake_refuses_to_dial_unless_allowed(app: Application) -> laravel::Result<()> {
    let fake = std::sync::Arc::new(safe_fetch_for_rust_laravel::SafeFetchFake::new());
    app.swap_as(fake.clone() as std::sync::Arc<dyn safe_fetch_for_rust_laravel::SafeFetchApi>);
    let error = GuardedRequest::get("https://hooks.example/")
        .send()
        .await
        .expect_err("refused to dial");
    assert!(matches!(error, SafeFetchError::UnfakedRequest), "{error:?}");
    fake.assert_guarded_request_sent();
    Ok(())
}

/// A raw UTF-8 `Location` (obs-text) is followed with its bytes percent-encoded, as Guzzle does
/// (`/café` → `/caf%C3%A9`); a blank one still ends the chain.
#[laravel::test(app = common::create)]
async fn a_non_ascii_location_is_followed_percent_encoded(app: Application) -> laravel::Result<()> {
    let _fake = local_fake(&app);
    let server = Server::start(vec![
        ("/cafe", redirect(302, "/café?q=é")),
        ("/caf%C3%A9?q=%C3%A9", ok("coffee")),
        ("/blank", redirect(302, "   ")),
    ])
    .await;
    let response = GuardedRequest::get(server.url("/cafe"))
        .policy(following(3))
        .send()
        .await?;
    assert_eq!(response.status().as_u16(), 200);
    assert_eq!(response.text(), "coffee");
    assert_eq!(response.url(), server.url("/caf%C3%A9?q=%C3%A9"));
    let blank = GuardedRequest::get(server.url("/blank"))
        .policy(following(3))
        .send()
        .await?;
    assert_eq!(blank.status().as_u16(), 302);
    Ok(())
}

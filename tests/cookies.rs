//! Cookies per hop, as the PHP twin keeps them: a fresh jar per send, filled from every hop's
//! `Set-Cookie`, applied to each later hop the cookie matches, and never planted by another origin.

mod common;

use common::{Answer, Server, local_fake, local_policy};
use laravel::testing::prelude::*;
use safe_fetch_for_rust_laravel::{GuardedRequest, GuardedResponse};

fn hops(port: u16) -> Vec<(String, Answer)> {
    let header = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    vec![
        (
            "/login".to_owned(),
            Answer::Plain(
                307,
                vec![header("location", "/next"), header("set-cookie", "session=abc; Path=/")],
                Vec::new(),
            ),
        ),
        (
            "/next".to_owned(),
            Answer::Plain(
                307,
                vec![header("location", &format!("http://other.test:{port}/x"))],
                Vec::new(),
            ),
        ),
        (
            "/x".to_owned(),
            Answer::Plain(
                200,
                vec![
                    header("set-cookie", "evil=1; Domain=local.test; Path=/"),
                    header("set-cookie", "own=1; Path=/"),
                ],
                b"ok".to_vec(),
            ),
        ),
    ]
}

fn following() -> safe_fetch_for_rust_laravel::DestinationPolicy {
    local_policy().follow_redirects(3).expect("a valid redirect limit")
}

fn jar(response: &GuardedResponse) -> Vec<String> {
    let mut jar: Vec<String> = response
        .cookies()
        .iter()
        .map(|cookie| format!("{}@{}", cookie.name(), cookie.domain()))
        .collect();
    jar.sort();
    jar
}

#[laravel::test(app = common::create)]
async fn each_hop_gets_the_cookies_it_matches(app: Application) -> laravel::Result<()> {
    let _fake = local_fake(&app);
    let server = Server::start_with(hops).await;

    let response = GuardedRequest::get(server.url("/login"))
        .policy(following())
        .send()
        .await?;
    assert_eq!(response.text(), "ok");
    let seen = server.seen();
    assert_eq!(seen.len(), 3);
    assert!(!seen[0].headers.contains_key("cookie"));
    assert_eq!(seen[1].headers["cookie"], "session=abc");
    assert!(!seen[2].headers.contains_key("cookie"));
    // other.test cannot plant a cookie for local.test; its own cookie stays its own.
    assert_eq!(jar(&response), ["own@other.test", "session@local.test"]);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn cookies_given_to_the_request_start_the_jar(app: Application) -> laravel::Result<()> {
    let _fake = local_fake(&app);
    let server = Server::start_with(hops).await;

    let response = GuardedRequest::get(server.url("/login"))
        .policy(following())
        .with_cookies([("pre", "1")], "local.test")
        .send()
        .await?;
    let seen = server.seen();
    assert_eq!(seen[0].headers["cookie"], "pre=1");
    assert_eq!(seen[1].headers["cookie"], "pre=1; session=abc");
    assert!(!seen[2].headers.contains_key("cookie"));
    assert_eq!(
        jar(&response),
        ["own@other.test", "pre@local.test", "session@local.test"]
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_request_can_turn_cookies_off(app: Application) -> laravel::Result<()> {
    let _fake = local_fake(&app);
    let server = Server::start_with(hops).await;

    let response = GuardedRequest::get(server.url("/login"))
        .policy(following())
        .without_cookies()
        .send()
        .await?;
    assert_eq!(response.text(), "ok");
    assert!(server.seen().iter().all(|seen| !seen.headers.contains_key("cookie")));
    assert_eq!(response.cookies().len(), 0);
    Ok(())
}

fn cross_origin(port: u16) -> Vec<(String, Answer)> {
    vec![
        (
            "/start".to_owned(),
            Answer::Plain(
                307,
                vec![("location".to_owned(), format!("http://other.test:{port}/end"))],
                Vec::new(),
            ),
        ),
        ("/end".to_owned(), common::ok("done")),
    ]
}

/// Guzzle's `CookieJar::fromArray` refuses a cookie whose domain is empty (`SetCookie::validate`),
/// so nothing is sent, to the first host or to a cross-origin hop.
#[laravel::test(app = common::create)]
async fn a_cookie_seeded_for_an_empty_domain_is_never_sent(app: Application) -> laravel::Result<()> {
    let _fake = local_fake(&app);
    for domain in ["", " ", ".", " .. "] {
        let server = Server::start_with(cross_origin).await;
        let response = GuardedRequest::get(server.url("/start"))
            .policy(following())
            .with_cookies([("session", "secret")], domain)
            .send()
            .await?;
        assert_eq!(response.text(), "done");
        assert!(
            server.seen().iter().all(|seen| !seen.headers.contains_key("cookie")),
            "{domain:?}"
        );
        assert!(response.cookies().is_empty(), "{domain:?}");
    }
    Ok(())
}

/// A seeded name with a character Guzzle's `SetCookie::validate` refuses is dropped, so it can't
/// smuggle another cookie into the header; a valid sibling still goes.
#[laravel::test(app = common::create)]
async fn a_seeded_cookie_name_with_a_separator_is_dropped(app: Application) -> laravel::Result<()> {
    let _fake = local_fake(&app);
    let server = Server::start(vec![("/x", common::ok("ok"))]).await;
    let response = GuardedRequest::get(server.url("/x"))
        .policy(local_policy())
        .with_cookies(
            [("a=1; admin", "true"), ("good", "1"), ("sp ace", "1"), ("semi;", "1")],
            "local.test",
        )
        .send()
        .await?;
    assert_eq!(server.seen()[0].headers["cookie"], "good=1");
    assert_eq!(jar(&response), ["good@local.test"]);
    Ok(())
}

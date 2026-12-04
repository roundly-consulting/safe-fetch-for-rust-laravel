//! The fake, `fetch` and `download` with Laravel's client faked.

mod common;

use std::sync::Arc;
use std::time::Duration;

use laravel::http::client;
use laravel::testing::prelude::*;
use safe_fetch_for_rust_laravel::data::FetchOptions;
use safe_fetch_for_rust_laravel::{
    DestinationPolicy, FakeDns, GuardedRequest, Reason, RedirectPolicy, SafeFetchApi, SafeFetchError, SafeFetchFake,
    Via, safe_fetch,
};

mod retry {
    pub use package_toolkit_for_rust_laravel::retry_after::RetryAfter;
}

fn faked(app: &Application) -> Arc<SafeFetchFake> {
    let fake = Arc::new(SafeFetchFake::new());
    app.swap_as(fake.clone() as Arc<dyn SafeFetchApi>);
    fake
}

// One scenario per fetch outcome, read top to bottom.
#[allow(clippy::too_many_lines)]
#[laravel::test(app = common::create)]
async fn fetch_reads_a_whole_answer(app: Application) -> laravel::Result<()> {
    let fake = faked(&app);
    let _http = client::fake()
        .with(
            "feeds.example/ok",
            client::response()
                .json(serde_json::json!({"a": 1}))
                .header("content-type", "application/json; charset=utf-8"),
        )
        .with(
            "feeds.example/moved",
            client::response().status(302).header("location", "/ok"),
        )
        .with(
            "feeds.example/busy",
            client::response().status(503).header("retry-after", "120"),
        )
        .with("feeds.example/gone", 404)
        .with("feeds.example/big", client::response().body("0123456789"))
        .with(
            "feeds.example/declared",
            client::response().body("x").header("content-length", "999"),
        );
    let guard = safe_fetch().await?;

    let fetched = guard
        .fetch(
            "https://feeds.example/moved",
            FetchOptions::new().accept("application/json").follow_redirects(true),
        )
        .await?;
    assert_eq!(fetched.status, 200);
    assert_eq!(fetched.url, "https://feeds.example/ok");
    assert_eq!(fetched.content_type.as_deref(), Some("application/json; charset=utf-8"));
    assert_eq!(fetched.json::<serde_json::Value>()?["a"], 1);
    assert!(fetched.header("Content-Type").is_some());
    assert!(fetched.text().contains("\"a\""));
    fake.assert_fetched("https://FEEDS.example/moved");
    fake.assert_fetched_where(|url| url.ends_with("/moved"));
    fake.assert_vetted_where(|vet| vet.via == Via::Fetch);

    let busy = guard
        .fetch("https://feeds.example/busy", FetchOptions::new())
        .await
        .expect_err("busy");
    assert_eq!(
        (busy.reason(), busy.status(), busy.retryable()),
        (Some(Reason::Status), Some(503), true)
    );
    assert_eq!(busy.retry_after(), Some(Duration::from_secs(120)));
    assert_eq!(retry::RetryAfter::retry_after(&busy), Some(Duration::from_secs(120)));
    assert_eq!(
        busy.refused()
            .and_then(safe_fetch_for_rust_laravel::Refusal::retry_after),
        Some(Duration::from_secs(120))
    );
    assert_eq!(
        busy.to_string(),
        "The URL cannot be fetched: the server answered with status 503."
    );

    let gone = guard
        .fetch("https://feeds.example/gone", FetchOptions::new())
        .await
        .expect_err("gone");
    assert_eq!(
        (gone.status(), gone.retryable(), gone.retry_after()),
        (Some(404), false, None)
    );

    let unfollowed = guard
        .fetch(
            "https://feeds.example/moved",
            FetchOptions::new().follow_redirects(false),
        )
        .await
        .expect_err("redirect is no 2xx");
    assert_eq!(unfollowed.status(), Some(302));

    let big = guard
        .fetch("https://feeds.example/big", FetchOptions::new().max_bytes(4))
        .await
        .expect_err("big");
    assert_eq!(big.reason(), Some(Reason::TooLarge));
    let declared = guard
        .fetch("https://feeds.example/declared", FetchOptions::new().max_bytes(10))
        .await;
    assert_eq!(declared.expect_err("declared").reason(), Some(Reason::TooLarge));

    let zero = guard
        .fetch("https://feeds.example/ok", FetchOptions::new().max_bytes(0))
        .await
        .expect_err("zero");
    assert_eq!(zero.to_string(), "A fetch byte cap must be at least 1, [0] given.");
    let slow = guard
        .fetch(
            "https://feeds.example/ok",
            FetchOptions::new().timeout(Duration::from_secs(601)),
        )
        .await
        .expect_err("slow");
    assert_eq!(
        slow.to_string(),
        "A fetch timeout must be between 1 and 600 seconds, [601] given."
    );

    let refused = guard
        .fetch("https://10.0.0.1/", FetchOptions::new())
        .await
        .expect_err("refused");
    assert_eq!(refused.reason(), Some(Reason::Blocked));
    fake.assert_refused("https://10.0.0.1/", None);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn download_writes_the_file_only_once_complete(app: Application) -> laravel::Result<()> {
    let fake = faked(&app);
    let _http = client::fake()
        .with(
            "files.example/report.csv",
            client::response().body("a,b\n1,2\n").header("content-type", "text/csv"),
        )
        .with("files.example/big", client::response().body("0123456789\n0123456789\n"));
    let dir = std::env::temp_dir().join(format!("safe-fetch-{}", std::process::id()));
    tokio::fs::create_dir_all(&dir).await?;
    let target = dir.join("report.csv");
    tokio::fs::write(&target, "old").await?;
    let guard = safe_fetch().await?;

    let file = guard
        .download("https://files.example/report.csv", &target, FetchOptions::new())
        .await?;
    assert_eq!((file.status, file.bytes), (200, 8));
    assert_eq!(file.content_type.as_deref(), Some("text/csv"));
    assert_eq!(file.header("content-type"), Some("text/csv"));
    assert_eq!(tokio::fs::read_to_string(&target).await?, "a,b\n1,2\n");
    fake.assert_downloaded("https://files.example/report.csv");
    fake.assert_downloaded_where(|url| url.contains("report"));

    let big = guard
        .download("https://files.example/big", &target, FetchOptions::new().max_bytes(12))
        .await
        .expect_err("too large");
    assert_eq!(big.reason(), Some(Reason::TooLarge));
    assert_eq!(tokio::fs::read_to_string(&target).await?, "a,b\n1,2\n");
    let mut leftovers = tokio::fs::read_dir(&dir).await?;
    let mut names = Vec::new();
    while let Some(entry) = leftovers.next_entry().await? {
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    assert_eq!(names, ["report.csv"]);

    let nowhere = guard
        .download(
            "https://files.example/report.csv",
            &dir.join("missing/x.csv"),
            FetchOptions::new(),
        )
        .await
        .expect_err("no directory");
    assert!(matches!(nowhere, SafeFetchError::Policy(_)), "{nowhere:?}");
    assert_eq!(
        nowhere.to_string(),
        "A download needs a file path in an existing, writable directory."
    );
    tokio::fs::remove_dir_all(&dir).await?;
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_redirect_from_https_to_http_is_refused(app: Application) -> laravel::Result<()> {
    faked(&app);
    let _http = client::fake()
        .with(
            "secure.example/a",
            client::response()
                .status(302)
                .header("location", "http://secure.example/b"),
        )
        .with("secure.example/b", "plain");
    let policy = DestinationPolicy::new()
        .allow_http()
        .redirects(RedirectPolicy::none().enabled(true, Some(3))?.with_statuses([302])?);

    let error = GuardedRequest::get("https://secure.example/a")
        .policy(policy.clone())
        .send()
        .await
        .expect_err("down");
    assert_eq!(error.reason(), Some(Reason::RedirectDowngrade));

    let lenient = policy
        .clone()
        .redirects(policy.redirect_policy().clone().allowing_downgrade(true));
    let response = GuardedRequest::get("https://secure.example/a")
        .policy(lenient)
        .send()
        .await?;
    assert_eq!(response.text(), "plain");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_fake_records_and_asserts(app: Application) -> laravel::Result<()> {
    let fake = faked(&app);
    fake.dns().resolve("inward.example", ["10.0.0.7"]);
    let guard = safe_fetch().await?;

    fake.assert_nothing_vetted();
    fake.assert_nothing_refused();
    fake.assert_nothing_fetched();
    fake.assert_nothing_downloaded();

    assert!(guard.allows("https://anything.example/", None).await);
    assert!(!guard.allows("https://inward.example/", None).await);
    assert!(guard.precheck("https://inward.example/", None).await.is_ok());
    assert!(guard.vet("ftp://x.example/", None).await.is_err());

    fake.assert_vetted("https://anything.example/");
    fake.assert_not_vetted("https://other.example/");
    fake.assert_refused("https://inward.example/", Some(Reason::Blocked));
    fake.assert_refused("ftp://x.example/", None);
    let recorded = fake.recorded();
    assert_eq!(recorded.len(), 4);
    assert_eq!(recorded[2].via, Via::Precheck);
    assert!(recorded[2].vetted.is_none() && !recorded[2].refused() && !recorded[2].is_hop());
    assert_eq!(
        recorded[0]
            .vetted
            .as_ref()
            .map(|vetted| vetted.addresses()[0].to_string())
            .as_deref(),
        Some("93.184.216.34")
    );

    fake.strict_dns();
    assert_eq!(
        guard
            .vet("https://unknown.example/", None)
            .await
            .expect_err("unresolved")
            .reason(),
        Some(Reason::Unresolved)
    );
    Ok(())
}

fn panic_message(run: impl FnOnce() + std::panic::UnwindSafe) -> String {
    let payload = std::panic::catch_unwind(run).expect_err("panicked");
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| payload.downcast_ref::<&str>().map(|text| (*text).to_owned()))
        .unwrap_or_default()
}

#[test]
fn the_fake_assertions_fail_with_the_php_messages() {
    let fake = Arc::new(SafeFetchFake::new());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let guard = fake.clone();
    runtime.block_on(async move {
        let _ = guard.vet("https://10.0.0.1/", None).await;
        let _ = guard.vet("https://ok.example/", None).await;
    });

    let check = |run: Box<dyn FnOnce(&SafeFetchFake)>| {
        let fake = fake.clone();
        panic_message(std::panic::AssertUnwindSafe(move || run(&fake)))
    };
    assert_eq!(
        check(Box::new(|fake| fake.assert_vetted("https://x.example/"))),
        "Expected [https://x.example/] to be vetted, but it was not."
    );
    assert_eq!(
        check(Box::new(|fake| fake.assert_vetted_where(|_| false))),
        "Expected a URL matching the callback to be vetted, but none was."
    );
    assert_eq!(
        check(Box::new(|fake| fake.assert_not_vetted("https://ok.example/"))),
        "Expected [https://ok.example/] not to be vetted, but it was vetted 1 time(s)."
    );
    assert_eq!(
        check(Box::new(|fake| fake.assert_refused("https://x.example/", None))),
        "Expected [https://x.example/] to be refused, but it was never vetted."
    );
    assert_eq!(
        check(Box::new(
            |fake| fake.assert_refused("https://ok.example/", Some(Reason::Blocked))
        )),
        "Expected [https://ok.example/] to be refused (blocked), but its verdicts were: ok."
    );
    assert_eq!(
        check(Box::new(
            safe_fetch_for_rust_laravel::SafeFetchFake::assert_nothing_refused
        )),
        "Expected nothing to be refused, but 1 URL(s) were: https://10.0.0.1/ (blocked)."
    );
    assert_eq!(
        check(Box::new(
            safe_fetch_for_rust_laravel::SafeFetchFake::assert_nothing_vetted
        )),
        "Expected nothing to be vetted, but 2 URL(s) were: https://10.0.0.1/, https://ok.example/."
    );
    assert_eq!(
        check(Box::new(|fake| fake.assert_fetched("https://x.example/"))),
        "Expected [https://x.example/] to be fetched, but it was not."
    );
    assert_eq!(
        check(Box::new(|fake| fake.assert_fetched_where(|_| false))),
        "Expected a URL matching the callback to be fetched, but none was."
    );
    assert_eq!(
        check(Box::new(|fake| fake.assert_downloaded("https://x.example/"))),
        "Expected [https://x.example/] to be downloaded, but it was not."
    );
    assert_eq!(
        check(Box::new(|fake| fake.assert_downloaded_where(|_| false))),
        "Expected a URL matching the callback to be downloaded, but none was."
    );
    assert_eq!(
        check(Box::new(
            safe_fetch_for_rust_laravel::SafeFetchFake::assert_guarded_request_sent
        )),
        "Expected a guarded request to pass the guard, but none did."
    );
    assert_eq!(
        check(Box::new(|fake| fake.assert_guarded_request_sent_where(|_| true))),
        "Expected a guarded request matching the callback to pass the guard, but none did."
    );
}

#[test]
fn the_fake_dns_pins_and_asserts() {
    let dns = Arc::new(FakeDns::new());
    dns.resolve("API.Example.", ["10.0.0.1", "10.0.0.1", "::1"])
        .unresolvable("gone.example");
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let resolver = dns.clone();
    let (found, gone, unknown) = runtime.block_on(async move {
        use safe_fetch_for_rust_laravel::HostResolver;
        (
            HostResolver::resolve(&*resolver, "api.example").await,
            HostResolver::resolve(&*resolver, "gone.example").await,
            HostResolver::resolve(&*resolver, "unknown.example").await,
        )
    });
    assert_eq!(found.len(), 2);
    assert!(gone.is_empty() && unknown.is_empty());
    assert_eq!(dns.lookups(), ["api.example", "gone.example", "unknown.example"]);
    dns.assert_looked_up("api.example");
    dns.assert_looked_up_times("API.example", 1);
    dns.assert_not_looked_up("other.example");

    let check = |run: Box<dyn FnOnce(&FakeDns)>| {
        let dns = dns.clone();
        panic_message(std::panic::AssertUnwindSafe(move || run(&dns)))
    };
    assert_eq!(
        check(Box::new(|dns| dns.assert_looked_up("x.example"))),
        "Expected [x.example] to be looked up, but it was not."
    );
    assert_eq!(
        check(Box::new(|dns| dns.assert_looked_up_times("api.example", 2))),
        "Expected [api.example] to be looked up 2 time(s), but it was looked up 1 time(s)."
    );
    assert_eq!(
        check(Box::new(|dns| dns.assert_not_looked_up("api.example"))),
        "Expected [api.example] not to be looked up, but it was looked up 1 time(s)."
    );
    assert_eq!(
        check(Box::new(safe_fetch_for_rust_laravel::FakeDns::assert_nothing_looked_up)),
        "Expected no DNS lookups, but 3 were made: api.example, gone.example, unknown.example."
    );
    assert_eq!(
        check(Box::new(|dns| {
            dns.resolve("a.example", Vec::<&str>::new());
        })),
        "Pin at least one address for [a.example], or call unresolvable()."
    );
    assert_eq!(
        check(Box::new(|dns| {
            dns.resolve("a.example", ["nope"]);
        })),
        "Cannot pin [a.example] to [nope]: not an IP address."
    );
    assert_eq!(
        check(Box::new(|dns| {
            dns.resolve("a.example:80", ["10.0.0.1"]);
        })),
        "Cannot pin [a.example:80]: not a host name the guard would look up."
    );
    assert_eq!(
        check(Box::new(|dns| {
            dns.resolve("10.0.0.1", ["10.0.0.1"]);
        })),
        "Cannot pin [10.0.0.1]: it is an address, and the guard never looks an address up."
    );
}

#[laravel::test(app = common::create)]
async fn a_plain_resolver_binding_feeds_the_real_guard(app: Application) -> laravel::Result<()> {
    let dns = Arc::new(FakeDns::new());
    dns.resolve("bound.example", ["93.184.216.34"]);
    app.swap_as(dns.clone() as Arc<dyn safe_fetch_for_rust_laravel::HostResolver>);
    let vetted = safe_fetch().await?.vet("https://bound.example/", None).await?;
    assert_eq!(vetted.addresses()[0].to_string(), "93.184.216.34");
    dns.assert_looked_up("bound.example");
    Ok(())
}

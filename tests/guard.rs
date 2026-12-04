//! Vetting, prechecking and the policy, through the app's API.

mod common;

use std::sync::Arc;

use laravel::event;
use laravel::testing::prelude::*;
use safe_fetch_for_rust_laravel::{
    BlockedBy, DestinationPolicy, DestinationRefused, FakeDns, HostResolver, Reason, SafeFetchApi, SafeFetchConfig,
    SafeFetchError, SafeFetchManager, SystemHostResolver, Via, networks, safe_fetch, urls,
};

fn with_dns(app: &Application) -> Arc<FakeDns> {
    let dns = Arc::new(FakeDns::new());
    dns.resolve(
        "public.example",
        ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"],
    )
    .resolve("inward.example", ["10.0.0.5"])
    .resolve("metadata.example", ["169.254.169.254"])
    .resolve(
        "mixed.example",
        ["93.184.216.34", "93.184.216.34", "::ffff:93.184.216.34"],
    );
    app.swap_as(dns.clone() as Arc<dyn HostResolver>);
    dns
}

fn reason(result: Result<impl std::fmt::Debug, SafeFetchError>) -> (Reason, Option<BlockedBy>) {
    let error = result.expect_err("refused");
    (error.reason().unwrap(), error.blocked_by())
}

#[laravel::test(app = common::create)]
async fn the_default_policy_is_https_only(app: Application) -> laravel::Result<()> {
    let dns = with_dns(&app);
    let guard = safe_fetch().await?;

    let vetted = guard.vet("https://Public.Example./a?b#c", None).await?;
    assert_eq!(vetted.url(), "https://public.example/a?b");
    assert_eq!(vetted.addresses().len(), 2);
    assert_eq!(
        vetted.resolve_entry().as_deref(),
        Some("public.example:443:93.184.216.34,[2606:2800:220:1:248:1893:25c8:1946]")
    );
    assert_eq!(
        reason(guard.vet("http://public.example/", None).await),
        (Reason::Scheme, None)
    );
    assert!(!guard.allows("https://inward.example/", None).await);
    assert!(guard.allows("https://public.example/", None).await);
    dns.assert_looked_up_times("public.example", 2);

    let deduped = guard.vet("https://mixed.example/", None).await?;
    assert_eq!(deduped.addresses().len(), 2);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn refusals_dispatch_an_event_with_the_host_only(app: Application) -> laravel::Result<()> {
    with_dns(&app);
    let events = event::fake();
    let guard = safe_fetch().await?;

    let _ = guard.vet("https://metadata.example/latest?token=secret", None).await;
    let _ = guard.precheck("https://api.localhost/", None).await;
    let _ = guard.allows("https://nowhere.example/", None).await;

    events.assert_dispatched_where::<DestinationRefused>(|event| {
        event.reason == Reason::Blocked
            && event.host == "metadata.example"
            && event.blocked_by == Some(BlockedBy::PrivateAddress)
            && event.via == Via::Vet
    });
    events.assert_dispatched_where::<DestinationRefused>(|event| {
        event.blocked_by == Some(BlockedBy::Hostname) && event.via == Via::Precheck
    });
    events.assert_dispatched_where::<DestinationRefused>(|event| {
        event.reason == Reason::Unresolved && event.via == Via::Allows
    });
    events.assert_dispatched_times::<DestinationRefused>(3);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_policy_carves_and_adds(app: Application) -> laravel::Result<()> {
    with_dns(&app);
    let guard = safe_fetch().await?;
    let base = DestinationPolicy::new();

    let allowlist = base.clone().allow_hosts(["*.example"])?;
    assert!(guard.vet("https://public.example/", Some(&allowlist)).await.is_ok());
    assert_eq!(
        reason(guard.vet("https://public.test/", Some(&allowlist)).await),
        (Reason::NotAllowed, None)
    );
    assert_eq!(
        reason(guard.vet("https://8.8.8.8/", Some(&allowlist)).await),
        (Reason::NotAllowed, None)
    );

    let blocked = base.clone().block_hosts(["public.example"])?;
    assert_eq!(
        reason(guard.vet("https://public.example/", Some(&blocked)).await),
        (Reason::Blocked, Some(BlockedBy::BlockedHost))
    );

    let ports = base.clone().ports(Some([8443]))?;
    assert_eq!(
        reason(guard.vet("https://public.example/", Some(&ports)).await),
        (Reason::Port, None)
    );
    assert!(guard.vet("https://public.example:8443/", Some(&ports)).await.is_ok());

    let private = base
        .clone()
        .trust_private_hosts(["inward.example", "metadata.example", "localhost"])?;
    assert_eq!(
        guard.vet("https://inward.example/", Some(&private)).await?.addresses()[0].to_string(),
        "10.0.0.5"
    );
    assert_eq!(
        reason(guard.vet("https://metadata.example/", Some(&private)).await),
        (Reason::Blocked, Some(BlockedBy::PrivateAddress))
    );
    assert!(guard.precheck("https://localhost/", Some(&private)).await.is_ok());

    let ranges = base.clone().allow_ranges(["169.254.169.254"])?;
    assert!(guard.vet("https://metadata.example/", Some(&ranges)).await.is_ok());
    assert!(
        guard
            .vet("https://[::ffff:169.254.169.254]/", Some(&ranges))
            .await
            .is_ok()
    );

    let refused_ranges = base.clone().block_ranges(["93.184.216.0/24"])?;
    assert_eq!(
        reason(guard.vet("https://public.example/", Some(&refused_ranges)).await),
        (Reason::Blocked, Some(BlockedBy::BlockedRange))
    );

    let app_hosts = base.clone().app_hosts(["*.example"])?.app_addresses(["8.8.8.8"])?;
    assert_eq!(
        reason(guard.vet("https://public.example/", Some(&app_hosts)).await),
        (Reason::Blocked, Some(BlockedBy::AppHost))
    );
    assert_eq!(
        reason(guard.vet("https://[::ffff:808:808]/", Some(&app_hosts)).await),
        (Reason::Blocked, Some(BlockedBy::AppHost))
    );
    let off = app_hosts.without_app_host_block();
    assert!(guard.vet("https://public.example/", Some(&off)).await.is_ok());
    assert!(guard.vet("https://8.8.8.8/", Some(&off)).await.is_ok());
    Ok(())
}

fn create_configured() -> Application {
    common::configure()
        .with_envs([
            ("APP_URL", "https://app.example"),
            ("SAFE_FETCH_ALLOW_HTTP", "yes"),
            ("SAFE_FETCH_REDIRECTS", "on"),
            ("SAFE_FETCH_MAX_REDIRECTS", "5"),
            ("SAFE_FETCH_REQUEST_MAX_BYTES", "1024"),
            ("SAFE_FETCH_REQUEST_TIMEOUT", "20"),
            ("SAFE_FETCH_REQUEST_READ_TIMEOUT", ""),
        ])
        .with_config(|config, _| {
            let section = config.section_mut::<SafeFetchConfig>();
            section.ports = Some(vec![443, 80]);
            section.blocked_hosts = vec!["blocked.example".to_owned()];
            section.private_hosts = vec!["*.internal".to_owned()];
            section.allowed_ranges = vec!["10.1.0.0/16".to_owned()];
            section.blocked_ranges = vec!["93.184.216.0/24".to_owned()];
            section.extra_app_hosts = vec!["admin.example".to_owned()];
            section.redirect_statuses = Some(vec![302, 307]);
            section.allow_downgrade = true;
            section.forward_headers = vec!["X-Trace".to_owned()];
        })
        .create()
}

#[laravel::test(app = create_configured)]
async fn the_settings_build_the_policy(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let policy = safe_fetch().await?.policy()?;
    assert_eq!(policy.allowed_schemes(), ["http", "https"]);
    assert_eq!(policy.allowed_ports(), Some(&[80, 443][..]));
    assert_eq!(policy.blocked_hosts(), ["blocked.example"]);
    assert_eq!(policy.private_hosts(), ["*.internal"]);
    assert_eq!(policy.allowed_ranges(), ["10.1.0.0/16"]);
    assert_eq!(policy.blocked_ranges(), ["93.184.216.0/24"]);
    assert_eq!(policy.app_host_names(), ["admin.example", "app.example"]);
    assert_eq!(policy.response_cap(), Some(1024));
    assert_eq!(policy.time_limit(), Some(std::time::Duration::from_secs(20)));
    assert_eq!(policy.read_time_limit(), None);
    let redirects = policy.redirect_policy();
    assert!(redirects.is_enabled());
    assert_eq!(redirects.max_redirects(), 5);
    assert_eq!(redirects.statuses(), [302, 307]);
    assert!(redirects.allows_downgrade());
    assert_eq!(redirects.forwarded_headers(), ["x-trace"]);
    Ok(())
}

fn create_with_address_app_url() -> Application {
    common::configure().with_envs([("APP_URL", "10.0.0.9:8080")]).create()
}

#[laravel::test(app = create_with_address_app_url)]
async fn an_address_app_url_is_refused_as_an_address(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let policy = safe_fetch().await?.policy()?;
    assert_eq!(policy.app_address_list(), ["10.0.0.9"]);
    assert_eq!(policy.app_host_names(), [] as [String; 0]);
    Ok(())
}

/// The boot error, or `None` when the application starts.
fn boot_error(builder: laravel::foundation::ApplicationBuilder) -> Option<String> {
    let app = builder.create();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .ok()?;
    runtime.block_on(app.boot()).err().map(|error| format!("{error:#}"))
}

#[test]
fn the_default_settings_boot() {
    assert_eq!(boot_error(common::configure()), None);
}

#[test]
fn an_invalid_setting_stops_the_app() {
    let error = boot_error(
        common::configure()
            .with_config(|config, _| config.section_mut::<SafeFetchConfig>().blocked_hosts = vec!["a b".to_owned()]),
    )
    .unwrap_or_default();
    assert!(error.contains("safe-fetch.hosts.blocked"), "{error}");
}

#[test]
#[should_panic(expected = "SAFE_FETCH_TIMEOUT")]
fn an_out_of_range_setting_stops_the_app() {
    let _ = common::configure().with_envs([("SAFE_FETCH_TIMEOUT", "601")]).create();
}

#[test]
fn an_allowed_range_of_everything_stops_the_app() {
    let error = boot_error(
        common::configure()
            .with_config(|config, _| config.section_mut::<SafeFetchConfig>().allowed_ranges = vec!["::/0".to_owned()]),
    )
    .unwrap_or_default();
    assert!(error.contains("safe-fetch.ranges.allowed"), "{error}");
}

#[tokio::test]
async fn the_guard_works_without_an_app() {
    let guard = SafeFetchManager::new();
    let refused = guard.vet("https://127.0.0.1/", None).await.expect_err("refused");
    assert_eq!(refused.blocked_by(), Some(BlockedBy::PrivateAddress));
    // Translations are registered per process: another test may have booted the provider already.
    assert!(
        [
            "The request was refused (blocked).",
            "The URL cannot be fetched: its destination is not allowed or cannot be reached."
        ]
        .contains(&refused.to_string().as_str())
    );
    assert_eq!(refused.url(), "https://127.0.0.1/");
    assert_eq!(refused.host(), "127.0.0.1");
    assert!(!refused.retryable());
    assert!(!format!("{refused:?}").contains("https://"));
    assert!(
        SystemHostResolver
            .resolve("localhost")
            .await
            .iter()
            .all(|address| networks::is_private(&address.to_string()))
    );
    assert_eq!(
        SystemHostResolver.resolve("nowhere.invalid").await,
        [] as [std::net::IpAddr; 0]
    );
    assert_eq!(
        urls::canonicalise("http://a.example:8080").unwrap().origin(),
        "http://a.example:8080"
    );
}

#[laravel::test(app = common::create)]
async fn messages_are_translated(app: Application) -> laravel::Result<()> {
    with_dns(&app);
    let guard = safe_fetch().await?;
    let refused = guard.vet("https://inward.example/", None).await.expect_err("refused");
    assert_eq!(
        refused.to_string(),
        "The URL cannot be fetched: its destination is not allowed or cannot be reached."
    );
    package_toolkit_for_rust_laravel::locale::set("sk");
    assert_eq!(
        refused.to_string(),
        "URL adresu nie je možné načítať: jej cieľ nie je povolený alebo nie je dostupný."
    );
    let unresolved = guard.vet("https://nowhere.example/", None).await.expect_err("refused");
    assert!(unresolved.retryable());
    assert!(matches!(unresolved, SafeFetchError::Unavailable(_)));
    Ok(())
}

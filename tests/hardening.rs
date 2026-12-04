//! Dual-review findings A6–A9, B4 and B6: secrets stay out of `Debug`, huge timeouts mean "no
//! limit", downloads clean up and never carry special mode bits, `SafeUrl::allow_http` keeps the
//! configured policy, and a slow DNS lookup is inside the time budget.

mod common;

use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Answer, Server, local_fake, local_policy, ok};
use laravel::testing::prelude::*;
use laravel::validation::{Rule, Rules};
use package_toolkit_for_rust_laravel::async_trait;
use safe_fetch_for_rust_laravel::data::FetchOptions;
use safe_fetch_for_rust_laravel::{
    GuardedRequest, HostResolver, Reason, SafeFetchApi, SafeFetchConfig, SafeFetchManager, SafeUrl, safe_fetch,
};

#[test]
fn debug_output_hides_credentials_bodies_and_urls() {
    let request = GuardedRequest::post("https://a.example/hook?sig=s3cret")
        .token("t0ken")
        .header("X-Api-Key", "k3y")
        .body("b0dy", "text/plain");
    let printed = format!("{request:?}");
    for secret in ["t0ken", "k3y", "s3cret", "b0dy"] {
        assert!(!printed.contains(secret), "{printed}");
    }
    assert!(
        printed.contains("a.example") && printed.contains("X-Api-Key"),
        "{printed}"
    );

    let options = FetchOptions::new().header("Authorization", "Bearer t0ken");
    let printed = format!("{options:?}");
    assert!(!printed.contains("t0ken"), "{printed}");
    assert!(printed.contains("Authorization"), "{printed}");
}

#[laravel::test(app = common::create)]
async fn a_huge_timeout_means_no_limit(app: Application) -> laravel::Result<()> {
    local_fake(&app);
    let server = Server::start(vec![("/", ok("fine"))]).await;
    let response = GuardedRequest::get(server.url("/"))
        .policy(local_policy())
        .timeout(Duration::MAX)
        .send()
        .await?;
    assert_eq!(response.text(), "fine");

    let stream = GuardedRequest::get(server.url("/"))
        .policy(local_policy())
        .timeout(Duration::MAX)
        .read_timeout(Duration::MAX)
        .stream()
        .await?;
    assert_eq!(stream.bytes().await?.as_ref(), b"fine");
    Ok(())
}

fn scratch(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("safe-fetch-hardening-{name}-{}", std::process::id()))
}

async fn names(dir: &Path) -> laravel::Result<Vec<String>> {
    let mut entries = tokio::fs::read_dir(dir).await?;
    let mut names = Vec::new();
    while let Some(entry) = entries.next_entry().await? {
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    Ok(names)
}

#[laravel::test(app = common::create)]
async fn a_download_drops_special_mode_bits(app: Application) -> laravel::Result<()> {
    local_fake(&app);
    let server = Server::start(vec![("/tool", ok("#!/bin/sh\n"))]).await;
    let dir = scratch("mode");
    tokio::fs::create_dir_all(&dir).await?;
    let target = dir.join("tool");
    tokio::fs::write(&target, "old").await?;
    tokio::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o4755)).await?;

    safe_fetch()
        .await?
        .download(
            &server.url("/tool"),
            &target,
            FetchOptions::new().policy(local_policy()),
        )
        .await?;
    let mode = tokio::fs::metadata(&target).await?.permissions().mode() & 0o7777;
    assert_eq!(mode, 0o755);
    tokio::fs::remove_dir_all(&dir).await?;
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_cancelled_download_leaves_no_temporary_file(app: Application) -> laravel::Result<()> {
    local_fake(&app);
    let chunks = vec![b"aaaa".to_vec(), b"bbbb".to_vec()];
    let server = Server::start(vec![(
        "/slow",
        Answer::Slow(Vec::new(), chunks, Duration::from_secs(2)),
    )])
    .await;
    let dir = scratch("cancel");
    tokio::fs::create_dir_all(&dir).await?;
    let target = dir.join("file.bin");
    let guard = safe_fetch().await?;

    let url = server.url("/slow");
    let download = guard.download(&url, &target, FetchOptions::new().policy(local_policy()));
    assert!(
        tokio::time::timeout(Duration::from_millis(500), download)
            .await
            .is_err()
    );
    assert_eq!(names(&dir).await?, Vec::<String>::new());
    tokio::fs::remove_dir_all(&dir).await?;
    Ok(())
}

/// A resolver whose answer takes five seconds.
struct SlowResolver;

#[async_trait]
impl HostResolver for SlowResolver {
    async fn resolve(&self, _host: &str) -> Vec<IpAddr> {
        tokio::time::sleep(Duration::from_secs(5)).await;
        vec!["127.0.0.1".parse().unwrap_or(IpAddr::from([127, 0, 0, 1]))]
    }
}

#[laravel::test(app = common::create)]
async fn a_slow_lookup_is_inside_the_time_budget(app: Application) -> laravel::Result<()> {
    app.swap_as(Arc::new(SafeFetchManager::with_resolver(Arc::new(SlowResolver))) as Arc<dyn SafeFetchApi>);
    let started = Instant::now();
    let error = GuardedRequest::get("http://slow.test/")
        .policy(local_policy())
        .timeout(Duration::from_secs(1))
        .send()
        .await
        .expect_err("timed out");
    assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    assert_eq!(error.reason(), Some(Reason::Timeout));
    assert!(error.retryable());
    Ok(())
}

fn blocking_config() -> Application {
    common::configure()
        .with_config(|config, _| {
            config.section_mut::<SafeFetchConfig>().blocked_hosts = vec!["blocked.example".to_owned()];
        })
        .create()
}

#[laravel::test(app = blocking_config)]
async fn allow_http_keeps_the_configured_policy(app: Application) -> laravel::Result<()> {
    let fake = Arc::new(safe_fetch_for_rust_laravel::SafeFetchFake::new());
    app.swap_as(fake as Arc<dyn SafeFetchApi>);
    let passes = |url: &str| {
        let rules = Rules::new().field("url", [Rule::custom(SafeUrl::new().allow_http())]);
        let input = serde_json::json!({ "url": url });
        async move {
            let serde_json::Value::Object(input) = input else {
                unreachable!()
            };
            rules.validate(&input).await.is_ok()
        }
    };
    assert!(passes("http://hooks.example/").await);
    assert!(!passes("http://blocked.example/").await);
    assert!(!passes("https://blocked.example/").await);
    assert!(
        SafeUrl::without_lookup()
            .allow_http()
            .passes("http://hooks.example/")
            .await
    );
    assert!(
        !SafeUrl::without_lookup()
            .allow_http()
            .passes("http://blocked.example/")
            .await
    );
    Ok(())
}

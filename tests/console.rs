//! `safe-fetch:check`.

mod common;

use std::sync::Arc;

use laravel::testing::prelude::*;
use safe_fetch_for_rust_laravel::{SafeFetchApi, SafeFetchConfig, SafeFetchFake};

fn create() -> Application {
    let app = common::create();
    let fake = Arc::new(SafeFetchFake::new());
    fake.dns()
        .resolve("hooks.example", ["93.184.216.34", "2606:2800:220:1::1"]);
    fake.dns().resolve("inward.example", ["10.0.0.3"]);
    app.swap_as(fake as Arc<dyn SafeFetchApi>);
    app
}

#[laravel::test(app = create)]
async fn a_url_is_judged(app: Application) -> laravel::Result<()> {
    app.command("safe-fetch:check https://hooks.example/path")
        .await
        .assert_successful()
        .assert_error_output_contains("Allowed.")
        .assert_output_contains("URL: https://hooks.example/path")
        .assert_output_contains("Addresses: 93.184.216.34, 2606:2800:220:1::1")
        .assert_output_contains("Pinned as: hooks.example:443:93.184.216.34,[2606:2800:220:1::1]");
    app.command("safe-fetch:check https://8.8.8.8/")
        .await
        .assert_successful()
        .assert_output_contains("Pinned as: address literal, nothing to resolve");
    app.command("safe-fetch:check https://inward.example/")
        .await
        .assert_failed()
        .assert_error_output_contains("Refused: blocked.")
        .assert_output_contains("Blocked by: private_address");
    app.command("safe-fetch:check http://hooks.example/")
        .await
        .assert_failed()
        .assert_error_output_contains("Refused: scheme.");
    app.command("safe-fetch:check http://hooks.example/ --http")
        .await
        .assert_successful();
    Ok(())
}

#[laravel::test(app = create)]
async fn a_verdict_prints_as_json(app: Application) -> laravel::Result<()> {
    let refused = app.command("safe-fetch:check https://inward.example/ --json").await;
    refused.assert_failed();
    let report: serde_json::Value = serde_json::from_str(refused.output().trim())?;
    assert_eq!(
        report,
        serde_json::json!({"allowed": false, "reason": "blocked", "retryable": false, "blocked_by": "private_address"})
    );
    let allowed = app.command("safe-fetch:check https://hooks.example/ --json").await;
    allowed.assert_successful();
    let report: serde_json::Value = serde_json::from_str(allowed.output().trim())?;
    assert_eq!(report["allowed"], true);
    assert_eq!(report["url"], "https://hooks.example/");
    assert_eq!(
        report["addresses"],
        serde_json::json!(["93.184.216.34", "2606:2800:220:1::1"])
    );
    testing_for_rust_laravel::json::assert_no_class_names(&report);
    Ok(())
}

#[laravel::test(app = create)]
async fn the_environment_check_reports(app: Application) -> laravel::Result<()> {
    app.command("safe-fetch:check")
        .await
        .assert_successful()
        .assert_output_contains("DNS pinning: on")
        .assert_output_contains("Configuration: valid");
    let json = app.command("safe-fetch:check --json").await;
    json.assert_successful();
    let report: serde_json::Value = serde_json::from_str(json.output().trim())?;
    assert_eq!(report["dns_pinning"], true);
    assert_eq!(report["configuration_valid"], true);
    assert_eq!(report["errors"], serde_json::json!([]));
    Ok(())
}

fn create_risky() -> Application {
    let app = common::configure()
        .with_envs([
            ("APP_ENV", "production"),
            ("APP_URL", "https://bad host"),
            ("SAFE_FETCH_ALLOW_HTTP", "true"),
        ])
        .with_config(|config, _| {
            let section = config.section_mut::<SafeFetchConfig>();
            section.allowed_ranges = vec![
                "10.0.0.0/7".to_owned(),
                "fd00::/16".to_owned(),
                "10.1.0.0/16".to_owned(),
            ];
            section.allow_downgrade = true;
        })
        .with_envs([("SAFE_FETCH_REDIRECTS", "true")])
        .create();
    app.swap_as(Arc::new(SafeFetchFake::new()) as Arc<dyn SafeFetchApi>);
    app
}

#[laravel::test(app = create_risky)]
async fn risky_settings_are_warned_about(app: Application) -> laravel::Result<()> {
    let json = app.command("safe-fetch:check --json").await;
    json.assert_successful();
    let report: serde_json::Value = serde_json::from_str(json.output().trim())?;
    assert_eq!(
        report["warnings"],
        serde_json::json!([
            "http is allowed in production (safe-fetch.allow_http): requests can be read and changed on the way.",
            "2 allowed range(s) are broader than /8 (IPv4) or /32 (IPv6) (safe-fetch.ranges.allowed).",
            "app.url names no host the guard can read, so the app's own host is not refused (safe-fetch.app_hosts.block).",
            "Redirects may drop from https to http (safe-fetch.redirects.allow_downgrade).",
        ])
    );
    app.command("safe-fetch:check")
        .await
        .assert_successful()
        .assert_error_output_contains("Redirects may drop");
    Ok(())
}

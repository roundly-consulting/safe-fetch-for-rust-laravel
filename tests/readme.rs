//! The README's usage example, run as written.

mod common;

use std::sync::Arc;

use laravel::http::client;
use laravel::testing::prelude::*;
use laravel::validation::{Rule, Rules};
use safe_fetch_for_rust_laravel::data::FetchOptions;
use safe_fetch_for_rust_laravel::{GuardedRequest, Reason, SafeFetchApi, SafeFetchFake, SafeUrl, safe_fetch};

#[laravel::test(app = common::create)]
async fn the_readme_example_works(app: Application) -> laravel::Result<()> {
    let fake = Arc::new(SafeFetchFake::new());
    app.swap_as(fake.clone() as Arc<dyn SafeFetchApi>);
    fake.dns().resolve("hooks.example.com", ["93.184.216.34"]);
    let http = client::fake().with("hooks.example.com/*", "ok");

    let input = serde_json::json!({"webhook_url": "https://hooks.example.com/in"});
    let serde_json::Value::Object(input) = input else {
        unreachable!()
    };
    assert!(
        Rules::new()
            .field("webhook_url", [Rule::custom(SafeUrl::new())])
            .validate(&input)
            .await
            .is_ok()
    );

    let hook_url = "https://hooks.example.com/in";
    let payload = serde_json::json!({"event": "paid"});
    let response = GuardedRequest::post(hook_url).json(&payload).send().await?;
    assert!(response.successful());

    let feed = safe_fetch()
        .await?
        .fetch("https://hooks.example.com/feed", FetchOptions::new())
        .await?;
    assert_eq!(feed.text(), "ok");

    match safe_fetch().await?.vet("http://169.254.169.254/latest", None).await {
        Err(error) => assert_eq!(error.reason(), Some(Reason::Scheme)),
        Ok(_) => unreachable!(),
    }

    let _ = safe_fetch().await?.vet("https://10.0.0.1/", None).await;
    fake.assert_refused("https://10.0.0.1/", Some(Reason::Blocked));
    http.assert_sent_count(2);
    Ok(())
}

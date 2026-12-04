//! The `SafeUrl` validation rule.

mod common;

use std::sync::Arc;

use laravel::testing::prelude::*;
use laravel::validation::{Rule, Rules, ValidationError};
use safe_fetch_for_rust_laravel::{DestinationPolicy, SafeFetchApi, SafeFetchFake, SafeUrl, Via};
use serde_json::{Value, json};

async fn errors(rule: SafeUrl, input: Value) -> Vec<String> {
    let Value::Object(input) = input else {
        panic!("not an object")
    };
    match Rules::new().field("url", [Rule::custom(rule)]).validate(&input).await {
        Ok(()) => Vec::new(),
        Err(ValidationError::Invalid(errors)) => {
            let rendered = serde_json::to_value(&errors).unwrap_or_default();
            rendered["url"].as_array().map_or_default(|messages| {
                messages
                    .iter()
                    .filter_map(|message| message.as_str().map(str::to_owned))
                    .collect()
            })
        }
        Err(error) => panic!("{error}"),
    }
}

const NONE: [String; 0] = [];

#[laravel::test(app = common::create)]
async fn the_rule_lets_only_fetchable_urls_through(app: Application) -> laravel::Result<()> {
    let fake = Arc::new(SafeFetchFake::new());
    app.swap_as(fake.clone() as Arc<dyn SafeFetchApi>);
    fake.dns().resolve("inward.example", ["10.0.0.2"]);
    let message = "The url must be a URL this application is allowed to fetch.";

    assert_eq!(
        errors(SafeUrl::new(), json!({"url": "https://hooks.example/a"})).await,
        NONE
    );
    assert_eq!(
        errors(SafeUrl::new(), json!({"url": "https://inward.example/"})).await,
        [message]
    );
    assert_eq!(errors(SafeUrl::new(), json!({"url": 42})).await, [message]);
    assert_eq!(errors(SafeUrl::new(), json!({})).await, NONE);
    assert_eq!(
        errors(SafeUrl::new(), json!({"url": "http://hooks.example/"})).await,
        [message]
    );
    let http = SafeUrl::new().policy(DestinationPolicy::new().allow_http());
    assert_eq!(errors(http, json!({"url": "http://hooks.example/"})).await, NONE);
    fake.assert_vetted_where(|vet| vet.via == Via::Allows);

    // Without a lookup the private answer is never seen: the request is vetted when sent.
    assert_eq!(
        errors(SafeUrl::without_lookup(), json!({"url": "https://inward.example/"})).await,
        NONE
    );
    assert_eq!(
        errors(SafeUrl::without_lookup(), json!({"url": "https://127.0.0.1/"})).await,
        [message]
    );
    fake.assert_vetted_where(|vet| vet.via == Via::Precheck);

    package_toolkit_for_rust_laravel::locale::set("sk");
    let slovak = errors(SafeUrl::new(), json!({"url": "https://inward.example/"})).await;
    assert_eq!(slovak.len(), 1);
    assert_ne!(slovak[0], message);
    Ok(())
}

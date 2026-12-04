//! What leaves the crate carries no Rust type names: events, verdicts, the vetted destination.

mod common;

use std::sync::Arc;

use laravel::event;
use laravel::testing::prelude::*;
use safe_fetch_for_rust_laravel::{
    BlockedBy, DestinationRefused, Reason, SafeFetchApi, SafeFetchFake, Via, safe_fetch,
};

#[laravel::test(app = common::create)]
async fn payloads_carry_no_class_names(app: Application) -> laravel::Result<()> {
    let fake = Arc::new(SafeFetchFake::new());
    app.swap_as(fake.clone() as Arc<dyn SafeFetchApi>);
    let events = event::fake();
    let guard = safe_fetch().await?;

    let vetted = guard.vet("https://hooks.example/", None).await?;
    let vetted = serde_json::to_value(&vetted)?;
    testing_for_rust_laravel::json::assert_no_class_names(&vetted);
    assert_eq!(vetted["host"], "hooks.example");

    let _ = guard.vet("https://10.0.0.1/", None).await;
    events.assert_dispatched_where::<DestinationRefused>(|event| {
        let payload = serde_json::to_value(event).unwrap_or_default();
        testing_for_rust_laravel::json::assert_no_class_names(&payload);
        payload == serde_json::json!({"reason": "blocked", "host": "10.0.0.1", "blocked_by": "private_address", "via": "vet"})
    });
    assert_eq!(Reason::ALL.len(), 17);
    assert_eq!(BlockedBy::AppHost.to_string(), "app_host");
    assert_eq!(Via::Download.to_string(), "download");
    Ok(())
}

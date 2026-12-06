//! How the package's errors behave inside the application.

mod common;

use std::sync::{Arc, Mutex};

use safe_fetch_for_rust_laravel::SafeFetchError;

/// A server-side failure (a download that can't be written, a bypassing option) is reported like
/// any other 5xx, as the PHP twin leaves its exceptions reportable.
#[laravel::test]
async fn a_server_error_is_reported() -> laravel::Result<()> {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&seen);
    let app = common::configure()
        .with_errors(move |errors, _| {
            let sink = Arc::clone(&sink);
            errors.report_all(move |error| sink.lock().unwrap().push(error.to_string()));
        })
        .create();
    app.scope(async || {
        laravel::report(SafeFetchError::UnfakedRequest);
        Ok::<(), laravel::Error>(())
    })
    .await?;
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert!(seen[0].contains("SafeFetchFake"), "{seen:?}");
    Ok(())
}

#[test]
fn the_enum_helpers_need_no_extra_dependency() {
    // `Helpers` is re-exported, so a host lists the reasons without adding the enums crate.
    use safe_fetch_for_rust_laravel::{Helpers, Reason};

    assert!(Reason::cases().contains(&Reason::Blocked));
    assert_eq!(Reason::values().len(), Reason::cases().len());
}

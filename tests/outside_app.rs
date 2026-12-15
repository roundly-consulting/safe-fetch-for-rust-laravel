//! Outside a running application the helper returns an error instead of panicking.

use package_toolkit_for_rust_laravel::app::NoApplication;
use safe_fetch_for_rust_laravel::safe_fetch;

#[tokio::test]
async fn the_helper_errors_outside_an_application() {
    let Err(error) = safe_fetch().await else {
        panic!("safe_fetch() outside an application must fail");
    };
    assert!(error.downcast_ref::<NoApplication>().is_some());
}

/// A guarded send needs the application's HTTP client: outside one, `fetch`, `send`, `stream` and
/// `download` return an error before any lookup or network I/O, instead of panicking.
#[tokio::test]
async fn guarded_requests_error_outside_an_application() {
    use safe_fetch_for_rust_laravel::data::FetchOptions;
    use safe_fetch_for_rust_laravel::{GuardedRequest, SafeFetchApi, SafeFetchError, SafeFetchManager};

    let outside = |error: &SafeFetchError| matches!(error, SafeFetchError::NoApplication(_));
    let manager = SafeFetchManager::new();
    let fetched = manager.fetch("https://93.184.216.34/", FetchOptions::new()).await;
    assert!(fetched.as_ref().is_err_and(outside), "{fetched:?}");
    let path = std::env::temp_dir().join("safe-fetch-outside-app.bin");
    let downloaded = manager
        .download("https://93.184.216.34/", &path, FetchOptions::new())
        .await;
    assert!(downloaded.as_ref().is_err_and(outside), "{downloaded:?}");
    assert!(!path.exists());
    let sent = GuardedRequest::get("https://93.184.216.34/").send().await;
    assert!(sent.as_ref().is_err_and(outside));
    let streamed = GuardedRequest::get("https://93.184.216.34/").stream().await;
    assert!(streamed.as_ref().is_err_and(outside));
}

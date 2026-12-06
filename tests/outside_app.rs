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

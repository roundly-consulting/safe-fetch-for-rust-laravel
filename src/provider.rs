use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::embed::Embedded;
use laravel::foundation::ServiceProvider;
use package_toolkit_for_rust_laravel::translation;

use crate::{NAMESPACE, SafeFetchApi, SafeFetchConfig, SafeFetchError, SafeFetchManager};

static LANG: Embedded = laravel::embed!("resources/lang");

/// Registers the package: its settings, translations, the guard's API and `safe-fetch:check`.
///
/// Bind your own [`HostResolver`](crate::HostResolver) with `app.instance_as` to change how names
/// are looked up; the system resolver is used otherwise.
#[derive(Debug, Clone, Copy, Default)]
pub struct SafeFetchServiceProvider;

impl ServiceProvider for SafeFetchServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        package_toolkit_for_rust_laravel::configure(config, env);
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        translation::register(NAMESPACE, &LANG);
        app.instance_as(Arc::new(SafeFetchManager::new()) as Arc<dyn SafeFetchApi>);
        app.discover(env!("CARGO_CRATE_NAME"));
        // A refused URL is the guard doing its job, not a fault to report.
        app.errors().dont_report::<SafeFetchError>();
    }

    // The trait's `boot` is async; the check only reads the configuration.
    #[allow(clippy::unused_async_trait_impl)]
    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        let config = app.config();
        config.section::<SafeFetchConfig>().policy(&config.app.url)?;
        Ok(())
    }
}

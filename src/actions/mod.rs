//! The package's use cases. The manager calls them; call them directly when you need one
//! without the container.

mod download_url;
mod fetch_url;
mod precheck_destination;
mod send_guarded_request;
mod vet_destination;

pub use download_url::DownloadUrl;
pub use fetch_url::FetchUrl;
pub use precheck_destination::PrecheckDestination;
pub use send_guarded_request::SendGuardedRequest;
pub use vet_destination::VetDestination;

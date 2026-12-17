<!-- roundly-hero:start -->
<p align="center">
  <a href="https://roundly-consulting.com/open-source/docs/safe-fetch-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=safe-fetch-for-rust-laravel">
    <img src="https://raw.githubusercontent.com/roundly-consulting/safe-fetch-for-rust-laravel/main/art/hero.png" alt="Safe Fetch for Rust Laravel — Roundly open source" width="100%">
  </a>
</p>
<!-- roundly-hero:end -->

<!-- roundly-badges:start -->
<p align="center">
  <a href="https://crates.io/crates/safe-fetch-for-rust-laravel"><img src="https://img.shields.io/crates/v/safe-fetch-for-rust-laravel?style=flat-square&label=release" alt="Latest release"></a>
  <a href="https://docs.rs/safe-fetch-for-rust-laravel"><img src="https://img.shields.io/docsrs/safe-fetch-for-rust-laravel?style=flat-square&label=docs.rs" alt="docs.rs"></a>
  <a href="https://github.com/roundly-consulting/safe-fetch-for-rust-laravel/actions/workflows/run-tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/safe-fetch-for-rust-laravel/run-tests.yml?branch=main&style=flat-square&label=tests" alt="Tests"></a>
  <a href="https://github.com/roundly-consulting/safe-fetch-for-rust-laravel/actions/workflows/lint.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/safe-fetch-for-rust-laravel/lint.yml?branch=main&style=flat-square&label=lint" alt="Lint"></a>
  <a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/donate-support%20our%20open%20source-F24E29?style=flat-square&logo=stripe&logoColor=white" alt="Donate"></a>
  <a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/patreon-become%20a%20patron-F96854?style=flat-square&logo=patreon&logoColor=white" alt="Patreon"></a>
  <a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=safe-fetch-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=flat-square&logo=bitcoin&logoColor=white" alt="Crypto"></a>
</p>
<!-- roundly-badges:end -->

# Safe Fetch for Rust Laravel

SSRF protection for Laravel Rust's HTTP client. URLs that came from outside (webhooks, link
previews, imports by URL) are canonicalised strictly, every address they resolve to is checked
against private, loopback and cloud-metadata networks, the connection is pinned to the addresses
that passed, and every redirect hop is vetted again.

## Installation

Requires Rust 1.99 and Laravel Rust 0.4.

```bash
cargo add safe-fetch-for-rust-laravel
```

## Usage

Register the provider, then send outbound requests to untrusted URLs through the guard:

```rust
use laravel::Application;
use safe_fetch_for_rust_laravel::data::FetchOptions;
use safe_fetch_for_rust_laravel::{GuardedRequest, Reason, SafeFetchServiceProvider, SafeUrl, safe_fetch};

Application::configure().with_providers(|providers| {
    providers.add(SafeFetchServiceProvider);
});

// Validate a submitted URL (one DNS lookup, every address judged):
#[laravel::input]
pub struct StoreWebhook {
    #[validate(required, SafeUrl::new())]
    webhook_url: String,
}

// Send to it: vetted, pinned to the vetted addresses, every redirect hop vetted again.
let response = GuardedRequest::post(&hook.url)
    .json(&payload)
    .send()
    .await?;

// Or read a whole answer, capped (SAFE_FETCH_MAX_BYTES) and 2xx only:
let feed = safe_fetch().await?.fetch(&feed_url, FetchOptions::new()).await?;

// A refusal says why, without leaking the address:
match safe_fetch().await?.vet("http://169.254.169.254/latest", None).await {
    Err(error) => assert_eq!(error.reason(), Some(Reason::Scheme)),
    Ok(_) => unreachable!(),
}
```

Tests swap in the fake, which runs the real guard over a fake DNS:

```rust
use std::sync::Arc;

use safe_fetch_for_rust_laravel::{Reason, SafeFetchApi, SafeFetchFake};

let fake = Arc::new(SafeFetchFake::new());
app.swap_as(fake.clone() as Arc<dyn SafeFetchApi>);
fake.dns().resolve("hooks.example.com", ["93.184.216.34"]);
// … run the code under test …
fake.assert_refused("https://10.0.0.1/", Some(Reason::Blocked));
```

<!-- roundly-docs:start -->
## Documentation

The full documentation (configuration, every feature and its API, and testing) lives on our
website: **[roundly-consulting.com/open-source/docs/safe-fetch-for-rust-laravel](https://roundly-consulting.com/open-source/docs/safe-fetch-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=safe-fetch-for-rust-laravel)**

Release notes are in [CHANGELOG.md](CHANGELOG.md). To contribute, see the
[contributing guide](https://github.com/roundly-consulting/.github/blob/main/CONTRIBUTING.md).
<!-- roundly-docs:end -->

<!-- roundly-support:start -->
## Support our work

This crate is free and open source, built and maintained by
[Roundly Consulting](https://roundly-consulting.com/open-source?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=safe-fetch-for-rust-laravel).
If it saves you time, please consider supporting our open-source work — a one-time donation, a
monthly pledge on Patreon or a crypto donation helps fund maintenance, new features and new
packages.

<a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/Donate-Support%20Roundly%20open%20source-F24E29?style=for-the-badge&logo=stripe&logoColor=white" alt="Donate to Roundly open source"></a>
<a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/Patreon-Become%20a%20patron-F96854?style=for-the-badge&logo=patreon&logoColor=white" alt="Become a patron on Patreon"></a>
<a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=safe-fetch-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/Crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=for-the-badge&logo=bitcoin&logoColor=white" alt="Donate crypto: BTC, ETH, BNB or SOL"></a>
<!-- roundly-support:end -->

## License

The MIT License (MIT). See [LICENSE.md](LICENSE.md).

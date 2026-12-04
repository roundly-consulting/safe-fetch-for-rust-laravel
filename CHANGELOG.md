# Changelog

All notable changes to `safe-fetch-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- The SSRF guard, ported from `safe-fetch-for-laravel` 1.2: strict URL canonicalising (UTS 46
  host names, no credentials, no ambiguous address forms), the shared blocked-network table
  (private, loopback, link-local, cloud metadata, reserved, IPv4 embedded in IPv6), host and
  range allow and block lists, private hosts, and the app's own hosts refused.
- `vet`, `allows`, `precheck`, `fetch` and `download` on `SafeFetchApi` (`safe_fetch()`), and
  guarded requests (`GuardedRequest`): DNS pinned in the transport, every redirect hop vetted
  again, credentials dropped across origins, response caps, time budgets and streaming.
- `DestinationPolicy` and `RedirectPolicy`, configured from the `SAFE_FETCH_*` settings
  (`SafeFetchConfig`) and checked at boot.
- The `SafeUrl` validation rule, the `safe-fetch:check` command, the `DestinationRefused` event,
  `SafeFetchFake` and `FakeDns` for tests, and en/sk messages.

# Changelog

All notable changes to `safe-fetch-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## 0.2.0 - 2026-12-17

### Changed

- Builds on Laravel Rust 0.4 (`laravel-rust = "0.4"`).

## 0.1.0 - 2026-12-16

### Changed

- Builds on Laravel Rust 0.3 (`laravel-rust = "0.3"`).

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
- A cookie jar per send, applied per hop as the PHP twin's (`with_cookies`, `without_cookies`,
  `GuardedResponse::cookies()`): cookies a redirect sets reach the later hops they match, and no
  origin can plant one for another.
- `async_trait` is re-exported for a host's own `HostResolver`, and `Helpers` for the `Reason`
  enum helpers (`Reason::cases()`, `to_options()`).

### Fixed

- A send, `fetch` or `download` outside a running application returns
  `SafeFetchError::NoApplication` (new variant, 500) before any vetting or I/O; it passed the guard
  and then panicked in the framework's context.
- A redirect whose `Location` carries raw non-ASCII bytes (`/café`) is followed with those bytes
  percent-encoded (`/caf%C3%A9`), as the PHP twin follows it through Guzzle; it ended the chain, and
  `fetch` failed with `status`.
- `with_cookies(.., "")` (a domain that is blank or only dots) stores no cookie, as Guzzle's
  `CookieJar::fromArray` refuses it; it matched every host, so the cookie reached the untrusted host
  and every cross-origin redirect hop.
- `with_cookies` drops a cookie whose name holds a control character, a space or one of
  `"(),/:;<=>?@\{}` (Guzzle's `SetCookie::validate`), so a name can no longer inject another cookie
  into the header.
- `safe_fetch()` returns an error outside a running application instead of panicking.
- `Debug` of `GuardedRequest`, `GuardedResponse`, `GuardedStream` and `FetchOptions` no longer
  prints header values, bodies or the URL's path and query (tokens, API keys, signed links).
- A huge timeout or read timeout (`Duration::MAX`) means "no limit" instead of panicking.
- The DNS lookup of each hop runs inside the request's time budget.
- A download masks the replaced file's setuid, setgid and sticky bits, as PHP does, writes through
  the handle it created, and removes its temporary file when the download is cancelled.
- `SafeUrl::allow_http()` (PHP's `safe_url:http`) accepts http under the configured policy.
- `Refusal::retry_after()` returns a `Duration`, like `SafeFetchError::retry_after()`, which no
  longer needs the `RetryAfter` trait imported.
- Policy errors name `without_host_allowlist()` and `None` instead of PHP's spelling.
- 500-class `SafeFetchError`s (including `Unavailable` 503 and `FetchFailed` 502) are reported again: the
  provider no longer calls `dont_report`. A refused URL (422) is never reported, as before.

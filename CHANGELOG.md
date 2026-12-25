# Changelog

All notable changes to `@mmmike/web-push` are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
this project follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.5.1] - 2026-12-25

### Changed

- The built `.mjs` files no longer carry the JSDoc, which stays in the `.d.mts` files where
  editors read it. That takes about 0.3 kB, gzipped, off a Worker that sends with the
  package and isn't minified.
- An `urgency` other than `very-low`, `low`, `normal` or `high` throws before sending,
  and `sendPushBatch` throws it once. It used to go out with every send, for the push
  service to refuse.
- `@mmmike/web-push/send` exports the `Logger` type its options use.

### Fixed

- `subscribe({ userVisibleOnly: false })` keeps the existing subscription when the browser
  refuses. Chrome refuses it everywhere but in an extension's service worker, and by then
  the old subscription had been removed, so the visitor was left with none.
- `retryAfterMs` is `null` for a `Retry-After` such as `-5` or `1.5`, which were read as
  dates in the past and gave `0`, meaning retry now. It's also capped at 2^31 - 1, since
  `setTimeout` fires at once for anything longer.
- A null subscription and an endpoint with a username or password throw
  `InvalidSubscriptionError`. Node threw a `TypeError` for both, which looks like a
  network failure, so a retry loop would repeat it forever.
- `isPushServiceEndpoint` returns `false` for an endpoint with a username, password or
  port. No browser's push service uses them, and `fetch` refuses some.
- A VAPID public key with padding, line breaks or standard base64 characters is sent as
  the unpadded base64url that RFC 8292 requires. It passed validation but went into the
  header as written, and a line break inside it made every send throw a `TypeError`.
- A response body that stalls or breaks off no longer replaces the status that came before
  it. A 429 kept neither its `statusCode` nor its `retryAfterMs`, and with a `logger` set,
  an accepted send could reject with a `TimeoutError`. A `logger` that throws no longer
  fails the send either.
- `createVapidJwt` and the send functions reject a public and private key from different
  pairs on Deno, as they already did on Node, Bun and Workers.

### Security

- Sends no longer follow redirects. A subscriber's `https:` endpoint could redirect a send
  to an `http:` address on your own network, whose response came back in
  `WebPushError.body`. A redirect now throws a `WebPushError` with its 3xx status.
- `WebPushError.endpoint` is no longer an enumerable property. `console` and loggers such
  as pino, which copy an error's fields instead of calling `toJSON`, wrote the full
  capability URL to the log.

## [1.5.0] - 2026-10-23

### Added

- `dist/AGENTS.md`, for coding agents working in a project that uses the package: each
  entry point and its exports, then the rules from
  [Rules for AI coding agents](https://web-push.thelazyweb.dev/ai-agents/), between markers
  so it can be pasted into a project's own `AGENTS.md`.
- `logger.debug` also receives each response's `location`, the push service's URL for the
  message, truncated like the endpoint since it's a capability URL, and the `ttl` in
  seconds that the push service kept, which RFC 8030 lets it shorten.
- `InvalidSubscriptionError`, thrown (or listed in a batch's `failed`) when a
  subscription's endpoint or keys are malformed. It extends `Error`, so existing checks
  still match, and it tells a subscription to delete apart from a mistake in your own
  VAPID config, payload, `topic`, `ttl` or `timeoutMs`, which still throws a plain
  `Error`.
- `isPushServiceEndpoint()`, which checks that an endpoint is on a browser's push service
  before your server stores a subscription a browser uploaded.

### Changed

- `subscribe({ registration })` from a page waits for that registration's worker to
  activate, following a replacement if it's superseded. A page could already pass a
  registration, but one still installing failed, and `serviceWorker.ready` never resolves
  for a worker outside the page's scope.

## [1.4.3] - 2026-10-23

### Changed

- The package no longer ships source maps. `dist/` isn't minified and mirrors `src/`
  file for file, so it reads the same without them.

### Fixed

- Bundling `@mmmike/web-push/send` with esbuild or wrangler no longer warns that it
  ignored `import "./vapid.mjs"`. `dist/` now holds one file per source module, so no
  entry point carries a bare import for `sideEffects: false` to drop.

## [1.4.2] - 2026-10-22

### Changed

- The documentation moved to https://web-push.thelazyweb.dev/, which also serves each
  page as Markdown to requests that send `Accept: text/markdown`. The package's
  `homepage` and the `@see` links in its JSDoc point there.

## [1.4.1] - 2026-10-22

### Fixed

- `sendPushBatch` re-signs each push service's VAPID token at half its lifetime. It
  used one token for the whole batch, so a batch that outlasted `vapidExpiration` sent
  expired tokens and filled `failed` with 401s and 403s.
- A `null` row in `sendPushBatch` lands in `failed` with an empty `endpoint` and a plain
  `Error`. It used to reject the whole batch while the other workers kept sending.
  Delete it from your own data, not by endpoint.
- A fractional `timeoutMs` is rounded up and a fractional `ttl` rounded down, since
  Node threw on the first and push services expect whole seconds in the `TTL` header.
- A `timeoutMs` over 2^31 - 1, which Node fired after 1 ms, and a `NaN` or negative
  `timeoutMs` or `ttl` now throw before sending. `sendPushBatch` throws once instead of
  filling `failed`.
- A delivered or gone send no longer waits on the response body unless a `logger` is
  set, so a slow body can't time out a message the push service already accepted.

### Security

- Push service responses are read up to 4 KB, then the stream is cancelled.
  `WebPushError.body` holds at most that much. Endpoints come from subscribers, and a
  hostile one could stream an unbounded body into memory on every send.
- The per-message ECDH key pair is generated non-extractable. Only its public half is
  ever exported.

## [1.4.0] - 2026-10-22

### Added

- **`RegistrationOption`** — the `{ registration }` option as its own type, exported from
  the root and `/client`. `getCurrentSubscription` and `unsubscribe` take it in place of
  `Pick<SubscribeOptions, "registration">`, and `SubscribeOptions` extends it. The shape
  is unchanged, so existing calls still compile.
- A documentation site at https://mmmikem.github.io/web-push/, with guides, a tutorial,
  and an API reference generated from the JSDoc, which now covers every field and every
  error a function can throw. The package's `homepage` points to it.

### Changed

- `subscribe` checks `vapidPublicKey` first and throws if it isn't a 65-byte P-256
  public key, even where push is unsupported, so a bad key never prompts the user or
  touches the existing subscription.
- A malformed subscription (unparseable endpoint, missing or non-base64url keys, a
  `p256dh` off the curve) gives a plain `Error` instead of a `TypeError` or
  `DOMException`. `sendPushNotification` throws it, and `sendPushBatch` files it under
  `failed`. A `TypeError` now means the network alone.
- A malformed VAPID key, whether not URL-safe base64 or not a valid P-256 key pair, makes
  `createVapidJwt`, `sendPushNotification` and `sendPushBatch` throw a plain `Error`
  instead of a `DOMException`. `subscribe` does the same for a `vapidPublicKey` that
  isn't URL-safe base64.
- `vapidExpiration` must be a whole number of seconds. `NaN` and fractions now throw
  before sending; `NaN` used to be signed into a JWT the push service then rejected.

## [1.4.0-beta.1] - 2026-10-20

### Added

- **`init` on `sendSubscriptionToServer` and `removeSubscriptionFromServer`** — an
  optional third argument, a `RequestInit` merged into the upload, for servers that
  need an `Authorization` header, cookies via `credentials`, or an abort `signal`. Its
  `method` replaces the default, so `removeSubscriptionFromServer` can reach a
  `POST /unsubscribe` route. Its headers merge with `Content-Type: application/json`
  rather than replacing it. The body stays the library's: passing one is a type error.

## [1.4.0-beta.0] - 2026-10-20

### Added

- **Subscribing from a service worker** — `subscribe(vapidPublicKey, { registration })`
  subscribes on the given registration, such as `self.registration` in a Chrome
  extension, instead of waiting on `navigator.serviceWorker.ready`. A worker can't show
  a permission prompt, so the notification permission it already holds decides between
  `subscribed` and `denied`. `getCurrentSubscription` and `unsubscribe` take the same
  `registration` option.
- **`userVisibleOnly`** — a `subscribe` option, default `true`. Chrome 121+ accepts
  `false` from an extension's service worker, for pushes that show no notification;
  every other context rejects it.
- **`SubscribeOptions`** — the options type, exported from the root and `/client`.

### Changed

- `subscribe` replaces an existing subscription created with a different
  `userVisibleOnly` mode (`isNew: true`), as it already did for a different VAPID key.
  A browser that doesn't report the mode keeps its subscription.
- `isPushSupported` checks `globalThis` instead of `window`, which workers don't have.

## [1.3.0] - 2026-08-14

### Added

- **`subscribe(vapidPublicKey)`** — the new name for `subscribeToPush`, same behavior.
  The pair `subscribe`/`unsubscribe` is symmetric where `subscribeToPush`/
  `unsubscribeFromPush` was not.
- **`unsubscribe()`** — unsubscribes and resolves to the subscription's endpoint (or
  `null` when there was nothing to unsubscribe), so the caller can prune the matching
  server-side record. The endpoint is returned even when the browser reports the
  unsubscribe as failed or rejects (e.g. the push service is unreachable): the
  caller's intent is to stop receiving pushes, and deleting the server record
  achieves that regardless.

### Deprecated

- **`subscribeToPush`** — alias of `subscribe`; switch at leisure, it will be removed
  in the next major.
- **`unsubscribeFromPush`** — its boolean return drops the endpoint the server needs
  to prune its record; use `unsubscribe` instead. Removal in the next major.

## [1.2.0] - 2026-08-13

### Added

- **`topicFromString(input)`** — derives a valid `topic` (RFC 8030 §5.4 collapse key)
  from an arbitrary string: the first 32 base64url characters of its SHA-256 digest.
  Deterministic, so collapse still works; opaque, so the raw key (`message:<id>`, a
  URL) never appears in a header the push service reads in plaintext. Always hashes —
  even input that is already a valid topic — because a conditional pass-through would
  make near-identical inputs produce unrelated wire values.

## [1.1.0] - 2026-08-13

### Added

- **`rawPayload(stringOrBytes)`** — marks a payload the caller has already serialized;
  `sendPushNotification` and `sendPushBatch` accept it in place of a `PushPayload` and
  encrypt the bytes verbatim. Service workers with their own payload shape (including
  `web-push` migrations carrying `icon`/`badge`/`actions`) keep a byte-identical wire
  format without a type cast. Deliberately a wrapper rather than a bare-`string`
  overload: a misdirected string would type-check, deliver, and only fail inside the
  service worker's `event.data.json()` on the device — wrapped, the opt-out of the
  typed contract stays visible at the call site.
- **`WebPushError.toJSON()`** — truncates `endpoint` (a capability URL: anyone holding
  it can push to the device) and `body`, so structured loggers that JSON-serialize
  errors don't persist a pushable URL. The error instance itself carries both in full.

### Changed

- **`PushPayload.body` is now optional**, matching the Notification API, where only the
  title is required; a payload without `body` renders a title-only notification.
- **Non-`https:` subscription endpoints are rejected** before anything is signed or sent
  (RFC 8030 §3: the push service must use TLS). `sendPushNotification` throws;
  `sendPushBatch` files the subscription under `failed`.
- **README:** endpoint-security guidance (capability URLs, log hygiene, allowlisting
  push hosts at registration time) and the difference between the payload `tag`
  (collapses on the device, via the service worker) and the `topic` option (collapses
  at the push service while the device is offline).

## [1.0.1] - 2026-08-12

First stable release, and the first with a test suite. The library gained validation,
structured errors, and standards-compliance tests; a few real bugs surfaced and were
fixed along the way. Breaking changes are called out under **Changed**; with the API
now settled and tested, this ships as stable so those breaks cost a major bump rather
than hiding under a pre-1.0 minor.

### Added

- **`sendPushBatch`** — send one notification to many subscriptions through a worker
  pool with bounded concurrency (default 100). Resolves to
  `{ delivered, gone, failed }` instead of throwing mid-batch: `delivered` counts
  accepted sends, `gone` lists the endpoints to delete (404/410), `failed` carries
  each undelivered send with its error. Caller-input mistakes (bad VAPID config,
  oversized payload, invalid topic) still throw, before anything is sent. Signs one
  VAPID JWT per push-service origin rather than one per message — the token is
  origin-scoped, so a batch of ten thousand costs a handful of ES256 signatures
  instead of ten thousand.
- **`SendPushOptions.signal` and `SendPushOptions.timeoutMs`** (default 30s) —
  every request carries an abort signal, so a push service that accepts the
  connection and never responds releases its pool slot instead of holding it for
  the platform's limit. Aborting `signal` also stops a batch from starting new
  sends.
- **Test suite (Vitest).** 134 tests across the codec, VAPID key generation and JWT
  signing, aes128gcm encryption, and the browser client flow, including an
  independent round-trip decrypt, the RFC 8291 Appendix A known-answer vector,
  ES256 verification of the actual `Authorization` JWT, and random-input sweeps
  over the codec lengths and payload-size boundaries. 100% line/branch/function
  coverage. New scripts: `test`, `test:watch`, `coverage`.
- **`WebPushError`** (exported) carrying `statusCode`, `body`, `endpoint`,
  `retryAfter` (the header verbatim), and `retryAfterMs` (parsed to milliseconds
  from now, whether the service sent delta-seconds or an HTTP-date), thrown on
  rate limits and other push-service errors so callers can back off and log.
- **`SendPushOptions.vapidExpiration`** (default `43200` / 12h) controls the VAPID
  JWT lifetime independently of the message `ttl`.
- **`SendPushOptions.urgency`** (`very-low` | `low` | `normal` | `high`) and
  **`SendPushOptions.topic`** (collapse key) emit the `Urgency` and `Topic` headers
  (RFC 8030).
- **Input validation with clear errors** for: VAPID subject (`mailto:`/`https:`),
  VAPID public key (65-byte `0x04` point) and private key (32-byte scalar),
  subscription `p256dh` (65-byte `0x04` point) and `auth` (≥16 bytes), `topic`
  (≤32 URL-safe base64 chars), and oversized payloads (see Bug C). On the client,
  `serializeSubscription` now throws `Subscription is missing its p256dh key` (or
  `auth`) instead of crashing on a null dereference.
- **Packaging:** `sideEffects: false`, `publint` + `@arethetypeswrong/cli` checks
  gating publish, and tag-driven releases published with npm provenance. (Format and
  Node floor are under **Changed**: ESM-only, `>=22.12`.)

### Changed

- **`subscribeToPush` now resolves to a `SubscribeResult`** (breaking) — the exported
  discriminated union `{ status: "subscribed", subscription, isNew }`,
  `{ status: "unsupported" }`, or `{ status: "denied" }` — instead of
  `PushSubscription | null`. The `null` return conflated "this browser can't do push"
  with "the user said no", and nothing told the caller whether the subscription still
  needed uploading; `isNew` now carries that. The `console.warn` calls on the failure
  paths are gone with it.
- **`subscribeToPush` rotates a subscription bound to a different VAPID key**
  (breaking) instead of returning it. A subscription created under a retired key is
  rejected by the push service on every send, so the old one is unsubscribed and
  replaced, and the result is flagged `isNew: true`. Browsers that don't report
  `options.applicationServerKey` keep their existing subscription.
- **The package is now ESM-only.** Shipping both formats meant two copies of
  `WebPushError` could coexist in one dependency tree, silently breaking
  `instanceof` against it, the only way to tell a push-service rejection from a
  malformed request, and what the Worker example uses. Node 22.12+ can `require()`
  ESM directly, so CJS consumers keep working.
- **Minimum Node version is now 22.12.** Node 18 and 20 have both reached end of
  life, the codebase targets the ES2023 library, and 22.12 is where `require(esm)`
  landed. Non-Node runtimes (Workers, Deno, Bun, Vercel Edge, browsers) are
  unaffected.
- **VAPID JWT expiry is now decoupled from `ttl`.** Previously the JWT `exp` was set
  to the message `ttl` (defaulting to 24h); it now defaults to 12h via
  `vapidExpiration`, and `ttl` drives only the `TTL` header. See Bug B.
- **`createVapidJwt` validates the expiration range** and throws outside 1–86400
  seconds: the RFC 8292 24-hour maximum on one side, zero and negative values on the
  other.
- **Rate-limit (429) and other non-2xx responses now throw `WebPushError`** instead of
  a generic `Error`. Still `instanceof Error`; messages are unchanged. `404`/`410`
  continue to resolve to `false`.
- **VAPID `subject` is now validated and rejected when malformed** (breaking). It must
  be a `mailto:` or `https:` URI; previously any string was forwarded untouched.
  Callers that passed a bare email address or an `http:` contact URL now get a thrown
  `Error` at send time instead of a request the push service would `401`. This is a
  fail-fast correctness fix, but it can break code that leaned on the old pass-through.
- **Internal structure:** the aes128gcm crypto core moved to `src/encrypt.ts` (kept
  out of the public API); ambiguous local names were clarified (the application-server
  ephemeral key, `ciphertext`, `body`); base64 encoding is now chunked.
- **README:** `PushPayload` documentation corrected to the actual shape
  (`title`, `body`, `url?`, `tag?`) and the new options + `WebPushError` documented.

### Fixed

- **Bug A - base64 stack overflow.** `uint8ArrayToUrlBase64` (and the client's
  `arrayBufferToUrlBase64`) used `String.fromCharCode(...array)`, which threw
  `RangeError: Maximum call stack size exceeded` on large inputs. Now encoded in
  chunks. (Latent in practice, only small keys flowed through it, but fixed and
  regression-tested.)
- **Bug B - VAPID token rejected for long TTLs.** Because the JWT `exp` was the message
  `ttl`, any `ttl` beyond 24h produced a token push services reject with `401`. For
  scale: the canonical `web-push` library defaults every send's `TTL` to four weeks
  (`2419200`), so a send loop carrying that habit into this package would have failed
  every time. Fixed by decoupling and capping (above).
- **Bug C - oversized payloads exceeded the push-service body limit.** Nothing
  rejected a plaintext large enough to push the encrypted request body past the
  4096-octet limit a push service must accept (RFC 8291 §4). Now throws a
  descriptive error when the payload exceeds **3993 bytes**, the true ceiling:
  a 4096-octet body minus the 86-byte aes128gcm header, the 1-byte padding
  delimiter, and the 16-byte GCM tag.
- **Bug D - `unsubscribeFromPush` crashed on unsupported browsers.** It reached for
  `navigator.serviceWorker.ready` without a support check, so where push is
  unavailable it rejected with a `TypeError` instead of resolving a boolean. It now
  resolves `true` (nothing to unsubscribe from), matching `subscribeToPush` and
  `getCurrentSubscription`, which already guarded.

### Security

- The RFC 8291 Appendix A known-answer test pins the encryption output byte-for-byte
  against the specification, guarding the key schedule (HKDF `info` strings, byte
  order, padding delimiter, header layout) against silent regressions.

## [0.1.0] - 2025-12-30

- Initial release: zero-dependency Web Push (RFC 8291 aes128gcm + RFC 8292 VAPID) for
  Cloudflare Workers, Deno, Bun, Vercel Edge, Node.js, and browsers, built on the Web
  Crypto API. Client subscription helpers, server-side send, and VAPID key generation
  via subpath exports.

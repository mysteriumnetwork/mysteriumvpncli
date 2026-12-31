# Domain discovery and failover

API and authentication requests normally start with the configured API URL;
cached availability can select a working alternative during a failure cooldown. Requests
have a default overall timeout of 30 seconds and a 5-second dial limit for
connecting (DNS/TCP). TLS handshakes, waiting for an API response, and reading its
body share the overall request budget; TLS has no separate timeout. With discovery enabled, transport failures
move directly to the next domain without retrying the failed domain.

An error of the API itself is its answer, whichever domain it came through. The
API's errors are JSON with an `error.code`; block pages and gateway errors lack it,
even when they are JSON. An API error neither changes the domain nor marks it as
failed. After an API error with HTTP 5xx, a POST such as `connect` is not repeated;
other requests are retried on the same domain.

HTTP 5xx responses from anything else retain normal retries. After a transport or
response-read failure, or an HTTP 5xx, 403, or 451 that is not an API error,
the CLI tries alternative domains in discovery mapping order. It replaces only
the hostname, preserving the scheme, port, path, query, headers, and request body.
HTTP 401 continues to use the existing token-refresh flow; other statuses do
not trigger domain discovery.

After HTTP 429 the CLI stays on the same domain and retries up to three times,
waiting 1, 2, and 4 seconds, or longer if `Retry-After` asks for it. If that is
more than 10 seconds, the command stops and reports the rate limit instead.

Discovery loads `https://static-resources-hub.github.io/config.json`, falling back
to `https://raw.githubusercontent.com/static-resources-hub/static-resources-hub.github.io/main/config.json`
if fetching or validation fails, with a 3-second timeout per discovery source.
The loader requires an Ed25519 signature over the RFC 8785 (JCS) canonical form
of the `signed` object. It trusts the bundled key `discovery-2026-11`; discovery
sources cannot supply public keys. At least one signature must verify against a
bundled key before schema version 1, metadata, expiration, and domain validation.
Unsigned configurations and older unsigned caches are rejected. Newly fetched
expired configurations are rejected; an authentic expired cache remains usable
for offline recovery under the existing cache policy.

The last valid configuration is stored atomically in `mystvpn/discovery.json`
inside the user's configuration directory. Discovery refreshes on demand during
failover, at most once an hour per process; successful primary requests never
fetch discovery. A fresh disk cache is reused across CLI invocations. An expired
cache remains usable for initial selection and refreshes only after an endpoint fails.
Invalid responses never replace the last valid configuration. If no configuration
is available, the original request error is returned. Sources and refresh intervals
can be extended through `internal/discovery.Loader`.

Domain availability is remembered across CLI invocations in
`mystvpn/domain-state.json` inside the user configuration directory. API and
browser app origins have separate preferences. Failed hosts are deprioritized
for 30 minutes, and the last working alternative is tried first during that
cooldown. After the cooldown, the primary is checked again. If other endpoints
fail, cooling-down hosts are still tried as a recovery path. This does not
require a public-IP lookup and adapts when the network changes.
Delete this file to reset availability preferences. Corrupt or unwritable state
does not prevent requests; cached hosts are only used if still present in discovery.

## Update notifications

Release notifications use domain discovery for `api.github.com`, sharing the
availability cache with other CLI requests. They send public GitHub headers and
omit the CLI's API bearer token. DNS/TCP dialing and each request attempt have
a 500 ms timeout, with a 2-second overall cap covering discovery and fallback
attempts. Discovery must publish working replacement domains serving the same
GitHub release metadata API paths.

`repository.mysterium.network` is an optional APT distribution channel. CLI
authentication, connection, and update notifications work independently of it.

# SoloID: design plan

A tiny self-hosted OpenID Connect provider, deployed as one Docker Compose service
behind an existing HTTPS reverse proxy. One JSON file configures multiple users
and apps, including Argon2id password hashes. No database. Keys initialize
automatically into a separate persistent file on first startup.

## Scope

- Email/password sign-in and shared browser sessions across configured apps.
- The operator manages users, passwords, and clients in read-only JSON config.
  SoloID generates and persists its signing key and cookie secret automatically.
- No signup, password reset, second factor, web admin UI, or consent screen.
- No refresh tokens in v1. No implicit/hybrid flow, dynamic registration,
  introspection, token revocation endpoint, request objects, or PAR.
- Run one long-lived process/replica. Not serverless or horizontally replicated.
- Target standard authorization-code clients that support mandatory PKCE S256.
  Compatibility must be tested per app; this is not an OpenID-certified provider.

## Stack

| Concern | Choice |
| --- | --- |
| Runtime | Go 1.27, one static binary with `CGO_ENABLED=0` |
| HTTP | Standard-library `net/http` with bounded bodies and server timeouts |
| HTML | Server-rendered `html/template`; contextual escaping, no browser JavaScript |
| Styling | One plain CSS stylesheet preserving the existing design, embedded with `go:embed` |
| JWTs / JWKS | `go-jose/v4`: RS256 ID tokens by default, opt-in ML-DSA-44 ID tokens, ML-DSA-44 access tokens |
| Passwords | `golang.org/x/crypto/argon2`, interoperable Argon2id PHC strings |
| Configuration | Typed structs and `encoding/json`, unknown-field rejection and explicit validation |
| Login failure counter | Bounded mutex-protected email counters and per-email gates |
| CLI | Standard-library `flag`, `x/term` for hidden password input; shared config/hash code |
| Build / tests | `go build`, `go vet`, `go test -race`, `httptest`, `coreos/go-oidc/v3` + `x/oauth2` client integration |
| Packaging | Multi-stage Go build, distroless static non-root runtime, embedded HTML/CSS |

Go replaces the earlier TypeScript/Hono stack completely. No Node, npm, JSX,
Tailwind compiler, or frontend dependency remains in the build or runtime.
Keep existing JSON config, user IDs, keys, hashes, protocol endpoints, and visual
design. The same binary serves HTTP and runs CLI commands.

## State: persistent keys, transient authorization state

**Correction to the original plan:** PKCE does not make a replayable authorization
code safe. OAuth requires authorization codes to be single-use. Store opaque codes
in memory rather than using stateless encrypted codes.

| State | Location | Lifetime / consequence |
| --- | --- | --- |
| Issuer, users, clients, hashes | Read-only `/config/config.json` | Operator-managed durable settings |
| RSA signing key, cookie secret, retained public keys | Owner-only `/data/keys.json` in a named volume | App-managed; initialized once and reused across restarts |
| Browser session | Signed HttpOnly cookie | Default 12 hours; survives restart with unchanged keys and credentials |
| Pending authorization / CSRF | Signed cookie | 10 minutes; a new transaction replaces the old one in that browser |
| Logout confirmation / CSRF | Signed cookie | 10 minutes |
| Authorization codes | In-process map, indexed by code digest | Random 256-bit values; 60 seconds, atomic single use, maximum 10,000 |
| Access / ID tokens | Signed JWTs held by the client | 15 minutes / 5 minutes |
| Failed-login counts and locks | In-process memory, keyed by normalized email | One-hour counting window, 15-minute lockout; cleared on restart |
| Login queues / hashing concurrency | In-process memory | Serialize attempts per email and bound Argon2 memory use |

Reloading a validated config atomically replaces the runtime and clears pending
codes while retaining failure counters. Restarting clears both. Neither requires
a database; already-issued cookies and tokens survive if their keys and user
credentials are unchanged. A code exchange interrupted by restart/reload must
restart authorization.

Go handles requests concurrently: protect code consumption, runtime replacement,
and counters with mutexes. Hashing and signing run outside the runtime lock.
Buffer responses, recheck the config snapshot, and publish cookies/tokens/redirects
under a read lock; a reload during a request discards its stale response with 503.
This also prevents a signing race from issuing credentials removed by a reload.

Cookies are signed, not encrypted: they contain no passwords or private keys.
Use an HKDF-derived cookie key from the persisted 32-byte random `secret`, with
distinct token types/audiences for session, pending-login, and logout cookies.
Tokens use a separate RSA signing key. Subjects are explicit, stable user IDs,
not emails or values derived from a rotating secret.

Check current configuration at authorization, token exchange, and `/userinfo`.
Removing a user/client or restricting an app blocks further provider access.
Bind sessions and access tokens to an HMAC of the current password hash; password
changes revoke that user's provider session and `/userinfo` access. Changing
`secret` revokes all such access, without changing user IDs. Existing app sessions
and externally verified ID tokens are not retroactively revoked.

Logout clears the browser cookies after confirmation. There is no server-side
session registry and no individual revocation of copied cookies. No coordinated
front-channel/back-channel logout of apps.

## Login failures and timing

| Situation | Message | Status |
| --- | --- | --- |
| Unknown email, wrong password, empty credentials, or user not allowed for the app | **Login Failed** | 401 |
| Email is locked | **Login Failed (Rate Limited)** | 429 plus `Retry-After` |

Refill the email as typed; never refill or reflect the password. Known-user and
unknown-user failures use the same form and status. HTML is not literally
byte-identical across transactions: the email and CSRF token differ. Invalid
transactions/CSRF and resource overload are separate protocol errors, not password
failure diagnoses.

For every ordinary, non-locked attempt, select the stored hash or a dummy hash,
then run the same Argon2id verifier before deciding success. Generate the dummy
hash from a random password when preparing the runtime. Require identical PHC
parameters for all configured hashes: Argon2id v19, 64 MiB, 3 passes, 4 lanes,
16-byte salt, 32-byte output. Unknown clients at `/token` also use a dummy check.

**Equal work is the objective, not an exact wall-clock guarantee.** Scheduling,
network noise, queue contention, lookup, and success redirects differ. Locked
attempts skip Argon2 equally for known and unknown emails. Overlong requests are
rejected before hashing for either kind of account. Cap passwords at 1024 UTF-8
bytes, emails at 254 UTF-8 bytes, request bodies at 16 KiB, and URLs at 8192
bytes. The CLI requires new passwords of at least 12 Unicode code points.

Run a diagnostic alternating wrong passwords for known users and unknown emails,
with warmup and 100 samples per group; report median/p95. Do not assert statistical
indistinguishability or put a fragile timing threshold in CI.

## Failed-login limiter

**Never key this limiter by IP.** Trim and lowercase the submitted email; apply
identical counting and lockout behavior to configured and nonexistent emails.
The defaults are fixed constants, not configuration knobs:

- Five failed passwords in a one-hour window starting at the first failure.
- The fifth failure returns `Login Failed` and starts a 15-minute lockout.
- Subsequent attempts, including correct passwords, return
  `Login Failed (Rate Limited)` until the lock expires. Retries do not extend it.
- After lock expiry, start a fresh count. A successful authorized login clears
  that email's failures. Correct credentials for a disallowed app fail generically,
  do not increase the counter, and create no session.
- Serialize attempts for the same email so parallel requests cannot evade the
  threshold. Retain counters across valid and failed config reloads.
- Bound tracked identities at 10,000, pending login attempts at 32, and concurrent
  Argon2 password verifications at two, including client-secret verification.
  Capacity exhaustion fails closed with 503 and `Retry-After`. Expiry alone is
  not a sufficient memory bound.

Use a small Go state machine rather than request-rate middleware: only failed
password checks consume the budget. A mutex protects the bounded entry table;
each entry has a cancellation-aware channel gate so same-email checks serialize.
Reserve capacity before hashing, including in-flight identities. A shared two-slot
channel bounds password verification across login and token endpoints. There is
no external rate-limiter service or general-purpose IP limiter.

Tradeoffs: someone who knows an email can deliberately lock it. Rotating emails
can still consume CPU or fill the bounded identity table. Use infrastructure
resource limits for availability. A valid existing SSO session does not require
another password attempt and is not blocked by a password lockout.

## Configuration and CLI

The schema and example live in `internal/soloid/config.go` and `deploy/config.example.json`.
The example intentionally has invalid hash placeholders; `init` prints a keyless
skeleton. Hashing passwords and provisioning confidential-client secrets remain
operator tasks, not part of automatic key initialization.

- `issuer`: HTTPS origin, no path/query/trailing slash; HTTP localhost for dev.
- `session_ttl`: defaults to `12h`, up to 30 days.
- `users`: nonempty list of unique stable `id`, unique normalized `email`, optional
  `name`, `password_hash`, and `email_verified` (defaults false). The operator must
  actually verify email ownership before setting the last field true.
- `clients`: nonempty list of unique `client_id`, optional display `name`, exact
  `redirect_uris`, optional `post_logout_redirect_uris`, and either a hashed secret
  or `public: true`. Every client uses PKCE S256. Optional `allowed_users` contains
  **user IDs**; omitted or `null` means all users, an empty array means none.

Reject unknown fields, invalid keys/hashes, duplicates, dangling user references,
wildcards/fragments/credentials in redirect URLs, and inconsistent client auth.
Only HTTPS and HTTP localhost callbacks are supported, not custom native schemes.

### Automatic persistent key initialization

`internal/soloid/state.go` owns loading and initializing `/data/keys.json`:

- Validate all config settings and any complete legacy key material before writes.
- State schema: `version: 2`, `secret` (canonical base64url of 32 random bytes),
  `signing_key` (complete RSA private JWK, generated at 2048 bits),
  `previous_public_keys` (at most five distinct public RSA JWKs),
  `ml_dsa_signing_key` (ML-DSA-44 private AKP JWK, RFC 9964), and
  `previous_ml_dsa_public_keys` (at most five). Derive each `kid` from its
  RFC 7638 SHA-256 thumbprint; JWKS never exports private components. Startup
  upgrades `version: 1` state once by adding an ML-DSA key, keeping all others.
- If state is missing on startup, create a private 0700 directory if needed,
  acquire an OS-released exclusive file lock, and recheck for existing state.
  Generate keys only when still absent. With legacy config keys, import them
  unchanged instead to preserve sessions, tokens, and retained JWKS keys.
- Write a 0600 temporary file in the same directory, fsync it, publish with an
  atomic hard link that cannot overwrite any existing file, and fsync the directory.
  Competing initializers must converge on the same persisted identity.
- Reject corrupt, unreadable, symlink, non-regular, oversized, insecurely
  permissioned, unsupported-version, or invalid key state; never regenerate it.
  Legacy key fields, if retained in config, must match persisted keys. Remove them
  after successful migration and backup; config remains read-only throughout.
- Reload requires existing valid state and never writes. `check` validates config
  and existing state without creating directories, locks, or keys; missing state
  is allowed for pre-start validation, not as proof of filesystem writability.
- Initialization is not automatic rotation. For manual rotation, stop the service,
  back up state, remove legacy config fields, and atomically replace state with
  correct ownership/modes. Retain old public keys for at least the access-token
  lifetime and as long as apps may send old ID-token logout hints, even after
  expiry. Once removed, clients must omit those hints and use `client_id` plus a
  registered post-logout redirect instead. Preserve `secret` unless intentionally
  revoking all SoloID sessions and `/userinfo` access.
- Back up config and keys encrypted/off-host, and test restoration. Lost keys mean
  lost signing identity: empty-state startup creates different keys, invalidating
  sessions/access tokens and removing old ID-token/logout-hint verification from
  new JWKS. Cached old public keys and app-owned sessions have their own lifetimes.
  Never treat deleting keys or `docker compose down -v` as a repair procedure.
- A stable Compose project name selects the same volume. Use a local filesystem
  with flock, hard links, and fsync; shared/network storage is unsupported. The lock
  protects initialization only: memory-only codes/counters still require one replica.

CLI commands in the single `soloid` binary:

- `serve` (default): start HTTP and handle SIGHUP plus graceful SIGTERM/SIGINT.
- `init`: print a keyless config skeleton with a random stable user ID; no disk writes.
- `hash`: prompt twice without echo; `--stdin` supports scripted input. Never
  accept a password as a command-line argument.
- `gen-secret`: print a random client secret and its Argon2id hash. Give the raw
  secret to the client, store only the hash in SoloID.
- `check --config PATH`: validate config and any existing state without writes or a server.
- `healthcheck`: check the local listener, used by Compose without a shell/curl.
- `version`: print embedded release/commit metadata, also used by integration tests.

`SOLOID_CONFIG`/`--config` selects the config file. `SOLOID_DATA_DIR`/`--data-dir`
selects the state directory (native default `./data`, image default `/data`); flags
override environment variables. SIGHUP reloads config and keys; invalid reloads
retain the previous runtime. Config hashes, state, and backups are sensitive and
must not be committed, logged, or world-readable. File locking uses `x/sys/unix`;
the supported runtime platforms are Linux and macOS.

## Protocol and browser flow

| Endpoint | Purpose |
| --- | --- |
| `GET /.well-known/openid-configuration` | Discovery |
| `GET /jwks.json` | Current and retained public signing keys |
| `GET /authorize` | Authorization code request |
| `GET, POST /login` | Email/password form |
| `POST /token` | Single-use code exchange |
| `GET, POST /userinfo` | Scope-filtered claims using an access token |
| `GET, POST /logout` | Confirm and end the browser session |
| `GET /healthz`, `GET /app.css` | Health and static styling |

1. Validate client and exact registered callback before redirecting any error.
   Reject duplicate parameters. Require `response_type=code`, `openid`, and S256.
   Preserve `state`/`nonce` and include issuer identification in the callback.
2. Reuse a valid session unless `prompt=login`, `select_account`, or `max_age`
   requires reauthentication. `prompt=none` returns `login_required` if interaction
   is necessary. Explicit consent requests return `consent_required`.
3. Store the pending request and random CSRF token in a signed cookie. Login POST
   requires both the matching form token and exact configured issuer `Origin`.
4. On success, set the session cookie and issue a random code. Return a 303 to
   the registered callback. No password or token appears in HTML or logs.
5. `/token` accepts form-encoded authorization-code grants. Authenticate the client
   with Basic/Post secret or `none` for public clients. Atomically consume the code
   and validate expiry, client, exact callback, PKCE verifier, user, and current
   app authorization. Reject replay, including concurrent exchange attempts.
6. Sign an ID token (`JWT` type, client audience; RS256, or ML-DSA-44 for clients
   that opt in) and an ML-DSA-44 access token (`at+jwt` type, `/userinfo`
   audience). Never accept one token type as the other.
7. `/userinfo` verifies the token and current config. Expose `email` and
   `email_verified` only for the email scope; `name` only for profile. Always `sub`.

ID tokens include issuer, subject, audience, issued/expiry times, `auth_time`, and
the requested nonce. Access tokens are for SoloID `/userinfo`, not arbitrary app
APIs. Ignore and do not grant `offline_access`; never return a refresh token.

Logout accepts a registered `client_id` or verified `id_token_hint` and optional
registered post-logout URI/state. Always require CSRF-protected user confirmation,
including for expired but correctly signed ID-token hints.

## Browser and HTTP defenses

- HTTPS cookies: `__Host-` prefix, Secure, HttpOnly, SameSite=Lax, Path=/, no Domain.
  HTTP localhost omits the prefix/Secure flag only for development.
- CSP blocks scripts, framing, and base URL changes; styles load from self.
  Omit `form-action` deliberately because browser enforcement on the post-login
  redirect can otherwise block app callbacks. Forms have fixed same-origin actions.
- Send `no-store`, `Referrer-Policy: same-origin`, `nosniff`, and
  `X-Frame-Options: DENY`. `no-referrer` suppresses Origin on browser form POSTs;
  `same-origin` preserves CSRF checks without sending referrers to external apps.
- CORS on protocol endpoints allows only origins of registered callbacks; do not
  allow credentialed cross-origin login/logout.
- Emit JSON outcome logs with normalized email, not passwords, tokens, codes, or
  key material. Emails are personal data. Proxy query logging needs separate care.

## Docker Compose and existing proxy

Ship `Dockerfile` and `deploy/compose.yaml`, with **only SoloID**. Do not deploy
Caddy or another proxy. The README includes Caddy examples for an existing proxy
on the host and one on a shared external Docker network.

- Multi-stage image: compile one static Go binary with embedded templates/CSS,
  run as distroless static non-root UID/GID 65532 with read-only root filesystem.
- Drop capabilities, set no-new-privileges. Only `/data` is writable via a named
  volume. Seed its directory in the image as UID/GID 65532, mode 0700, so Docker's
  volume copy-up works without a root init service. Keep the root filesystem read-only.
  Bind-mounted data directories must be provisioned with these permissions manually.
- Mount `./config:/config:ro` as a directory so atomic file replacement works.
  Directory mode 0750 and file mode 0640 with a readable group are suitable on a
  conventional Linux host. Directories require execute permission.
- Listen on port 3000; publish only `127.0.0.1` by default. For a remote proxy,
  bind a private interface and firewall access. For Docker networking, remove
  port publication and join the existing external proxy network.
- Proxy terminates HTTPS, serves the issuer at its own hostname/root, preserves
  cookies, and does not cache. Do not trust forwarded addresses for authentication.
- Build locally until images are published. CI tests pushes and PRs. A separate
  GitHub Release `published` workflow tests and publishes a GHCR image from the
  release tag; no publishing on draft releases, tag pushes alone, or PRs.
- Bake the semantic release tag and full commit SHA into the binary with linker flags.
  The footer shows `Powered by SoloID v0.1.0 (abcdef0)`, linking the version to
  its GitHub release and the short hash to its full commit. Development builds
  omit the version; source archives without Git metadata show an unlinked unknown
  commit. Prereleases do not move the stable major.minor or `latest` image tags.

## Verification and delivery

Deliver as one pull request with code, config example, CLI, deployment, tests,
and operational README. Do not merge or publish a release as part of the PR.

- Run gofmt, `go vet`, `go test -race`, and the static binary build. No CSS build.
- Cover redirect injection, duplicate parameters, CSRF/cookie forgery, scope and
  token-type separation, client authentication, PKCE, replay, expiry, SSO/logout,
  restrictions, and config changes. Test both known and unknown email lockouts,
  expiry boundaries, reset, and concurrent failures.
- Use a real binary and `coreos/go-oidc/v3` + `x/oauth2` to exercise discovery, login, code exchange,
  ID-token signature verification through JWKS, and userinfo. Exercise CLI and HUP.
- Cover generation, reuse, migration preserving cookies/tokens/JWKS, invalid config
  without writes, non-writing checks/reloads, unsafe/conflicting state rejection,
  and competing initializers. Exercise durability across real-process restart.
- Build and boot Compose, validate health/discovery/public JWKS/CSS, container CLI,
  owner-only state owned by UID/GID 65532, read-only root, and key/JWKS durability
  across container recreation. Cleanup removes only the smoke test's uniquely
  named disposable volume, never operator state.
- Inspect rendered login, failure, lockout, narrow layout, and logout states in a
  browser, including keyboard/pointer interaction. No browser JavaScript is required.
- Keep the timing diagnostic separate from deterministic CI assertions. Do not
  claim protocol certification or app interoperability that has not been tested.

## UX without refresh tokens

Server-side apps often keep their own sessions after login. Their session lifetime
is independent of SoloID's token lifetimes. When a new token is needed, the app
redirects through `/authorize`; an active SoloID session usually avoids another
password prompt, but the redirect still happens. Forced login or expired sessions
require credentials, and clients that require refresh tokens may be incompatible.

SPAs needing a fresh `/userinfo` access token must navigate through authorization
after 15 minutes, potentially losing unsaved state unless they preserve it. Hidden
iframe renewal is not supported (framing is denied and cookies are SameSite=Lax).
Native/CLI apps may reopen a browser and cannot renew credentials unattended;
custom-scheme native callbacks are also outside v1. No promise of seamless
background renewal. A future refresh-token design must address rotation, replay
detection, and revocation rather than simply issuing long-lived stateless tokens.

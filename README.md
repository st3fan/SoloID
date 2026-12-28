![SoloID — The Solo Identity Provider. Just for you.](docs/images/banner.png)

A small self-hosted OpenID Connect provider: one JSON file, email/password login,
multiple users and apps, and no database. Built in Go with `net/http`, escaped
HTML templates, and embedded CSS. One static binary; no Node, frontend build,
browser JavaScript, signup, second factor, or refresh tokens.

**Deploy one container with Docker Compose behind your existing HTTPS reverse
proxy.** SoloID does not deploy or manage that proxy.

## Start with Docker Compose

Requires Docker with Compose. Run the commands below from `deploy/` in a checkout
of this repository. Until an image release is published, build it locally:

```sh
SOLOID_COMMIT=$(git rev-parse HEAD) docker compose build
mkdir -p config
chmod 700 config
umask 077
docker compose run --rm -T soloid init > config/config.json
docker compose run --rm soloid hash
docker compose run --rm soloid gen-secret
```

`init` prints an optional config **skeleton**, not keys or working credentials.
You can also copy `config.example.json` instead. Signing keys and the cookie secret
are generated automatically on the first successful server startup.
Edit `config/config.json`:

1. Set `issuer` to the public HTTPS origin, e.g. `https://id.example.com`, without a
   trailing slash or path.
2. Set your email and name. Paste the output of `hash` into `password_hash`.
   `hash` prompts twice without echo. It requires at least 12 Unicode code points
   and at most 1024 UTF-8 bytes; a single-code-point emoji such as 😀 counts once,
   not twice as it would in UTF-16 units.
3. Configure each app's exact callback URL. Give the app the `client_secret` from
   `gen-secret`; put only its `client_secret_hash` in SoloID's config.
4. Keep each user's `id` unchanged for that person's lifetime. Use a different
   opaque ID for every additional user (a UUID is fine); never reuse a deleted
   user's ID. `init` generates a random 256-bit ID.

The runtime container uses UID/GID **65532**. On a standard Linux Docker host, make
the config readable by that group, but not world-readable:

```sh
sudo chown -R root:65532 config
sudo chmod 750 config
sudo chmod 640 config/config.json
docker compose run --rm soloid check --config /config/config.json
docker compose up -d
docker compose logs -f soloid
```

Use `sudoedit config/config.json` for subsequent edits. Rootless Docker and other
hosts may need different ownership/ACLs to let container UID 65532 read the file.
The directory needs execute permission; the file needs only read permission.
Keep the config and backups outside version control. Password and client-secret
hashes are sensitive even though they are not plaintext credentials.

The container has a read-only root filesystem, drops Linux capabilities, runs
non-root, and checks `/healthz`. It publishes `127.0.0.1:3000` by default. Change
the host port with `SOLOID_PORT`; keep it unreachable from the public Internet.
Only `/data` is writable: Compose mounts the persistent named volume `data` there.
Docker initializes a fresh volume from the image with UID/GID 65532 and mode 0700;
no root init service or manual key bootstrap is needed. Mount the config directory,
rather than an individual file, so atomic file replacements are visible on reload.

## Connect your existing reverse proxy

Use a dedicated hostname at `/`, terminate TLS at the proxy, preserve cookies,
and disable caching. Do not add another login/authentication layer in front of
SoloID's protocol endpoints. SoloID uses its configured issuer for URLs and
checks login/logout POST `Origin` against it. Forwarded IP headers do not affect
authentication or rate limiting.

For Caddy running on the same host, add this to **your existing Caddyfile**:

```caddyfile
id.example.com {
    reverse_proxy 127.0.0.1:3000
}
```

If Caddy is in another Compose project, remove SoloID's `ports` mapping and join
the existing proxy network instead:

```yaml
services:
  soloid:
    # Keep the other service settings from deploy/compose.yaml; remove ports.
    networks: [proxy]
networks:
  proxy:
    external: true
    name: your-existing-proxy-network
```

Then use this alternative in the existing Caddyfile:

```caddyfile
id.example.com {
    reverse_proxy soloid:3000
}
```

For a proxy on another host, bind with `SOLOID_BIND` to a private interface and
firewall access to the proxy only. Use a trusted/private network for the HTTP hop.

## Configure users and clients

See [deploy/config.example.json](deploy/config.example.json) for the shape of the
file. Its placeholder hashes intentionally fail validation; replace them with the
CLI outputs. There are no key fields to fill in. Unknown config fields are rejected.

| Field | Meaning |
| --- | --- |
| `issuer` | Public origin. HTTPS required, except `http://localhost[:port]` for development. |
| `session_ttl` | Default `12h`; positive integer followed by `m`, `h`, or `d`, up to 30 days. |
| `users[].id` | Stable opaque subject (`sub`). Unique, 1–128 ASCII letters/digits/`_`/`-`. |
| `users[].email` | Unique after trimming and lowercasing; used for login. |
| `users[].name` | Optional display name returned with the `profile` scope. |
| `users[].email_verified` | Defaults to false. Set true only after independently verifying the address. SoloID sends no verification emails. |
| `users[].password_hash` | Argon2id PHC hash generated by `hash`. Fixed 64 MiB, 3 passes, 4 lanes, 16-byte salt, 32-byte output. |
| `clients[].client_id` | Unique app identifier with the same character limits as user IDs. |
| `clients[].name` | Optional friendly label on the login form. |
| `clients[].client_secret_hash` | Required for confidential clients. Generated by `gen-secret`. |
| `clients[].public` | Set true for clients unable to keep a secret; then omit the secret hash. |
| `clients[].redirect_uris` | Exact HTTPS callback URLs, or HTTP localhost for development. No wildcards, fragments, or URL credentials. |
| `clients[].post_logout_redirect_uris` | Optional exact return URLs after logout. |
| `clients[].allowed_users` | Optional list of **user IDs**, not emails. Omit or use `null` for all configured users; `[]` denies everyone. |
| `clients[].id_token_signed_response_alg` | Optional. `RS256` (default) or post-quantum `ML-DSA-44`. Set `ML-DSA-44` only for apps whose OIDC library verifies it. |

At least one user and client are required. All apps are owner-approved; there is
no consent UI. Rate limits are deliberately not configurable.

### Persistent keys and upgrades

Operator-managed `/config/config.json` contains the issuer, users/password hashes,
and apps/client-secret hashes. App-managed `/data/keys.json` contains `version: 2`,
the 32-byte base64url cookie `secret`, an RSA-2048 private `signing_key`,
`previous_public_keys` (up to five retained public RSA JWKs), a post-quantum
ML-DSA-44 private `ml_dsa_signing_key` (RFC 9964 AKP JWK), and
`previous_ml_dsa_public_keys` (up to five retained public ML-DSA-44 JWKs). Keep the entire data
directory private (0700), with `keys.json` readable/writable only by its owner
(0600). It must be owned by the runtime user; symlink directories/files are rejected.
For a bind mount instead of the named volume, provision these permissions yourself.

Startup validates all settings before writing anything. If state is absent, it
generates keys once, or imports complete legacy keys from your existing config.
Initialization is locked and publishes a fully written, synced file atomically
without overwriting an existing file. Later starts reuse that identity. Corrupt,
unreadable, insecurely permissioned, or conflicting state stops startup; it is
**never silently replaced**. Restore damaged state from backup, not by deleting it.

On upgrade, keep your existing config for the first startup: its `secret`,
`signing_key`, and `previous_public_keys` are imported unchanged, preserving signed
sessions, tokens, and JWKS. After verifying startup and backing up the new state,
remove those three legacy fields from the config. Until then they must match
persisted keys; editing only the config keys is rejected rather than rotating them.
Keep user IDs and password hashes unchanged to preserve the corresponding sessions.
ML-DSA keys exist only in `keys.json`; config cannot contain them.

Upgrading from a release that wrote `version: 1` state adds a new ML-DSA-44 key
on the first startup and atomically replaces `keys.json` with `version: 2`,
keeping the cookie secret and RSA keys, so sessions, ID tokens, and JWKS are
unchanged. Access tokens issued before the upgrade stop working at `/userinfo`
(they expire within 15 minutes anyway). `check` validates `version: 1` state
without writing, and a SIGHUP reload refuses it until restart. **Back up
`keys.json` before upgrading**: older releases cannot read `version: 2`, so a
downgrade needs the backup.

`check` validates settings and any existing state without creating a directory,
lock, or keys. Before first startup it can succeed with no state; that does not
prove the data location is writable. SIGHUP requires valid existing state and
never initializes missing keys; a failed reload keeps the previous live runtime.

### Post-quantum readiness

A future quantum computer could break RSA, so it could forge RS256 ID tokens
from SoloID's public key. That risk starts only once such a computer exists,
because tokens expire within minutes. SoloID's other cryptography (HS256
cookies with a 256-bit key, Argon2id hashes, SHA-256 PKCE, and 256-bit random
secrets) stays secure against known quantum attacks.

- **Access tokens** already use post-quantum ML-DSA-44. Apps are unaffected.
- **ID tokens** use RS256 until you opt an app in with
  `"id_token_signed_response_alg": "ML-DSA-44"`. Before you do:
  - Confirm the app's OIDC or JWT library verifies ML-DSA-44 (RFC 9964). Many
    do not yet, including `coreos/go-oidc`, PyJWT, and Auth0's libraries.
  - Check **every** app, not only the one you opt in. The first opt-in adds an
    ML-DSA key (`"kty": "AKP"`) to the shared JWKS, and an app that fails on
    unknown key types may stop accepting all SoloID ID tokens.
  - Expect larger ID tokens: about 3.6 KB instead of 0.7 KB. Apps that store the
    ID token in a cookie can exceed the 4 KB browser cookie limit.
  - Opt the app back out by removing the setting; reload applies it.
- **Transport** is the only place where traffic recorded today could be
  decrypted later, including passwords and tokens. TLS terminates at your
  proxy, so use a proxy that negotiates hybrid post-quantum key exchange
  (`X25519MLKEM768`). Caddy 2.10 or newer, and nginx built with OpenSSL 3.5
  or newer, do this by default unless their config sets its own curve list.
  Check with `openssl s_client -connect id.example.com:443 -groups X25519MLKEM768`
  (OpenSSL 3.5 or newer), which prints `Negotiated TLS1.3 group: X25519MLKEM768`.

## Configure an app

Discovery: `https://id.example.com/.well-known/openid-configuration`.

- Use **authorization code flow with PKCE S256**, including confidential clients.
- Scopes: `openid`, optionally `email` and `profile`.
- Client authentication: `client_secret_basic`, `client_secret_post`, or `none`
  for public clients.
- ID tokens use RS256, or ML-DSA-44 for apps configured with
  `id_token_signed_response_alg`. SoloID publishes its ML-DSA keys in JWKS and
  lists `ML-DSA-44` in discovery only while at least one app uses it. Logout
  accepts hints signed with either algorithm. ID tokens last 5 minutes, and include `auth_time` and the requested
  nonce. Access tokens last 15 minutes, are signed with post-quantum ML-DSA-44,
  and are **only for SoloID's `/userinfo`**, not general-purpose credentials for
  your APIs. Apps should treat them as opaque.
- Refresh tokens are not issued. `offline_access` is ignored and not granted.

Example Grafana settings (adjust URLs and supply its client secret securely):

```ini
[auth.generic_oauth]
enabled = true
name = SoloID
allow_sign_up = true
client_id = grafana
scopes = openid email profile
auth_url = https://id.example.com/authorize
token_url = https://id.example.com/token
api_url = https://id.example.com/userinfo
use_pkce = true
use_refresh_token = false
login_attribute_path = sub
email_attribute_path = email
name_attribute_path = name
```

Set Grafana's `GF_AUTH_GENERIC_OAUTH_CLIENT_SECRET` through your secret-management
mechanism. Register `https://grafana.example.com/login/generic_oauth` in SoloID.
This is a configuration example, not a claim that every Grafana version was tested.

## Operations

Run from `deploy/`:

```sh
# Validate before reloading; failed reloads keep the old configuration.
docker compose run --rm soloid check --config /config/config.json
docker compose kill -s HUP soloid

# Restart / logs
docker compose restart soloid
docker compose logs -f soloid

# Once images are released, use an explicit version in SOLOID_IMAGE if desired.
docker compose pull
docker compose up -d
```

- A valid reload is atomic, keeps failure counters, and drops pending authorization
  codes. A restart also clears counters. Signed sessions survive when keys and
  user passwords are unchanged; an interrupted sign-in must be started again.
- Removing a user/client or tightening `allowed_users` stops new grants and
  `/userinfo` access. Changing a password hash invalidates that user's SoloID
  sessions and access tokens. Apps may retain their own sessions regardless.
- `/logout` asks for confirmation, then clears SoloID cookies. It supports
  `client_id`, signed `id_token_hint`, `post_logout_redirect_uri`, and `state`.
  There is no front-channel or back-channel app logout, and copied cookies cannot
  be individually revoked.
- Automatic initialization does not schedule key rotation. For manual rotation,
  back up state, stop SoloID, and atomically replace `signing_key` in `keys.json`
  while preserving version, cookie secret, owner, and permissions. Remove legacy
  config key fields first. Retain the previous public
  JWK in `previous_public_keys` for at least 15 minutes **and for as long as apps
  may send old ID tokens as logout hints**. This can be the app's session lifetime,
  not the ID token's five-minute expiry: SoloID accepts expired, signed logout hints.
  After removing a key, clients must omit hints signed by it and instead supply
  `client_id` with their registered `post_logout_redirect_uri`; logout still requires
  confirmation. Supplying `client_id` alongside an unverifiable hint does not bypass
  signature validation. Do not copy old private fields into `previous_public_keys`.
  Rotate `ml_dsa_signing_key` the same way, retaining the previous public ML-DSA
  JWK in `previous_ml_dsa_public_keys` for at least 15 minutes so outstanding
  access tokens keep working at `/userinfo`.
  Changing `secret` in `keys.json` invalidates all SoloID sessions and `/userinfo` access, but does
  not change user IDs.
- Protect access logs at your proxy: callback query strings contain authorization
  codes. SoloID logs outcomes and email addresses as JSON, never passwords, codes,
  tokens, or keys. Emails in logs are personal data; set retention accordingly.

### Backups and key loss

Back up **both** config and the data volume, encrypted and off-host, and test
restoration. The private RSA and ML-DSA keys and the cookie secret allow impersonation; never
commit, log, or share `keys.json`. For a consistent copy, stop the service before
copying the state, then restart it (run from `deploy/`):

```sh
umask 077
docker compose stop soloid
docker compose cp soloid:/data/keys.json ./keys.backup.json
chmod 600 keys.backup.json
docker compose start soloid
```

Move that backup into secure storage along with a copy of `config/config.json`;
do not leave it in the checkout. Restore while stopped into the correct volume,
with UID/GID 65532, directory mode 0700, and file mode 0600. Keep the Compose
project name stable: changing it normally selects a different named volume.
`docker compose down` preserves the volume; **`docker compose down -v` deletes it**.

Losing the only key backup loses the signing identity. Starting with empty state
generates a different identity: existing SoloID sessions and access tokens stop
working, and old ID tokens/logout hints cannot be verified using the new JWKS
(apps with cached old keys may still accept old ID tokens until expiry). App-owned
sessions are separate. Stable user IDs are not changed. The initialization lock
prevents first-start races, but does **not** make multiple replicas safe: codes and
failure counters remain process-local. Use one replica and a local filesystem
supporting file locks, hard links, and fsync; shared/network storage is not supported.

## Security and limitations

This is a small, deliberately limited provider, **not an OpenID-certified product**.
Review it before trusting it with sensitive applications.

- Unknown emails undergo the same Argon2id verification as known users, using a
  dummy random-password hash with identical settings. Failures say **Login Failed**
  (401). Equivalent work reduces timing-based enumeration; it cannot guarantee
  identical wall-clock times. The HTML has the same structure, apart from the
  submitted email and transaction-specific CSRF value.
- Five failed passwords per normalized email in a one-hour window lock that email
  for 15 minutes. Attempts while locked say **Login Failed (Rate Limited)** (429)
  with `Retry-After`; the fifth failure itself is still 401. Successful login
  clears that email's count. Unknown emails behave the same. IPs are never keys.
- Concurrent attempts for an email are serialized. Argon2 verification is capped
  at two concurrent jobs, login queues at 32 requests, and tracked identities and
  authorization codes at 10,000 each. Capacity exhaustion returns 503, not an
  authentication bypass. Per-email lockouts allow denial of service by someone who
  knows an email. Rotating email inputs can still consume CPU; use infrastructure
  resource limits for availability. Expiry alone is not a memory bound.
- Authorization codes are random, stored only in memory, expire after 60 seconds,
  and are consumed atomically once. Restarting or reloading invalidates them.
  Run **one process/replica**, not clustered or serverless.
- Login and logout use a signed transaction cookie, CSRF form token, and exact
  Origin check. Secure, HttpOnly, SameSite=Lax cookies use `__Host-` names in HTTPS
  deployments. Development HTTP localhost cookies omit the Secure flag/prefix.
  Starting another login in the same browser replaces the pending transaction.
- `prompt=none`, `prompt=login`, `prompt=select_account`, and `max_age` are handled.
  Explicit consent requests are rejected (`consent_required`); claims requests,
  request objects, PAR, implicit/hybrid flows, dynamic registration, token
  introspection/revocation, and custom-scheme native callbacks are not supported.
- Server-side apps often maintain their own sessions, so token expiry need not
  interrupt users. Apps requiring a fresh access token must redirect through
  SoloID again; an active SoloID session usually avoids another password prompt.
  SPAs may lose unsaved state during navigation, and native apps may reopen a
  browser. There is no unattended/background token renewal or hidden-iframe flow.
  Clients requiring refresh tokens may be incompatible.

## Development and tests

Go 1.27+ (no npm or C toolchain needed for the application build):

```sh
go mod download
go vet ./...
go test -race ./...
go run ./scripts/build
# Optional diagnostic, not part of CI:
SOLOID_TIMING=1 go test ./internal/soloid -run '^TestTimingDiagnostic$' -count=1 -v
```

The race detector requires a C compiler on the development/CI host; the shipped
binary is built with `CGO_ENABLED=0`. The only runtime dependencies are Go libraries:
`go-jose/v4` for JWT/JWK operations, `x/crypto/argon2` for passwords, `x/sys/unix`
for initialization locking and safe file opens, and `x/term` for hidden CLI password
input. The supported runtime platforms are Linux and macOS. Tests also use
`coreos/go-oidc/v3` and `x/oauth2`.

Tests use disposable keys and credentials. They cover the HTTP security contract,
concurrent code replay and login failures, expiry, CLI operations, real-process
SIGHUP reloads, restart durability, legacy key import, unsafe state rejection,
competing initializers, reload during signing, and a complete Go OIDC client flow including
signature verification through discovery/JWKS. The timing diagnostic compares 100
wrong-password samples for known and unknown emails, without a pass/fail threshold.

With Docker, Compose, curl, and jq available, `bash scripts/compose-smoke.sh` builds and boots the Compose
service, checks discovery/JWKS/CSS, CLI, non-root state permissions, and durability
across container recreation. It removes only its uniquely named disposable project
volume and fixture config. It refuses to overwrite `deploy/config/config.json`
and uses host port 3000.

For local development, generate a config with `bin/soloid init`, set its issuer
to `http://localhost:3000`, fill in real hashes, then run
`SOLOID_CONFIG=/absolute/path/config.json bin/soloid`. Native runs use `./data` by
default; set `--data-dir /absolute/path/data` or `SOLOID_DATA_DIR` to keep a stable
location across working-directory changes (the flag takes precedence). `serve`
creates a missing directory with mode 0700; `check` never creates it.
`go run ./cmd/soloid` also
starts the server; rebuild/restart after Go, template, or CSS edits. All UI assets
are embedded, so the binary runs from any working directory. `bin/soloid --help`
lists CLI commands, including `healthcheck` and `version`.
Do not use `go run ./scripts/fixture-config` for a real deployment.

## Migrating from the earlier implementation

The legacy JSON key fields, RSA JWKs, Argon2id PHC hashes, user IDs, and OIDC URLs
remain compatible. Keep your existing config for automatic key import as described
above; do not regenerate user IDs or keys.
The CLI is now `soloid <command>` instead of `node dist/cli.js <command>`;
Docker Compose invokes the Go binary directly. Rebuild the container when updating.
Restarting drops outstanding codes and failure counters, as before. The signed
cookie format and credential binding are preserved for unchanged configuration.

## Releases and build identity

Publish a GitHub Release with a semantic version tag such as `v0.1.0` or
`v0.2.0-rc.1`. The **Release image** workflow checks out that tag, resolves its exact
commit, runs tests and the Compose smoke test, then builds and publishes an amd64
image to GHCR. Draft releases and tag pushes alone do not trigger publishing.
Stable releases update the version, major.minor, and `latest` image tags;
prereleases do not update major.minor or `latest`.

The release tag and full commit SHA are baked into the Go binary with linker flags using
`SOLOID_VERSION` and `SOLOID_COMMIT` build inputs (Docker build arguments for images).
The footer shows `Powered by SoloID v0.1.0 (abcdef0)`, with separate links to the
release and full commit on GitHub. Runtime environment changes cannot relabel a
built image. Release builds fail if the version is invalid or the commit is unknown.

Development builds omit the version: `Powered by SoloID (abcdef0)`.
`go run ./scripts/build` reads the checkout's commit automatically. Plain
`go build`/`go run` use Go's embedded VCS revision when available. Docker cannot read `.git`, so use the build command
above or `docker build --build-arg SOLOID_COMMIT=$(git rev-parse HEAD) .`.
Source archives or development images built without a commit display `(unknown)`
without a broken GitHub link. There is no separately maintained package version.

CI runs tests and the Compose smoke test. A PR does not publish an image or deploy
anything. The implementation decisions are recorded in [PLAN.md](PLAN.md).

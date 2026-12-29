# Technology

## Languages and frameworks

- Go 1.27 or newer, with dependencies pinned in `go.mod` and `go.sum`.
- Standard-library `net/http` for the OpenID Connect provider and `flag` for the CLI. The same executable serves HTTP and provides operator commands.
- Server-rendered `html/template` pages and plain CSS embedded with `go:embed`. No browser JavaScript, Node runtime, frontend framework, or CSS compilation step.
- `go-jose/v4` for JWKs and JWTs: RS256 (RSA-2048) ID tokens by default with per-client post-quantum ML-DSA-44 (RFC 9964, Go `crypto/mldsa`), ML-DSA-44 access tokens, and HS256 signed cookies. `x/crypto/argon2` for password and confidential-client secret hashes, and `x/term` for hidden CLI password entry.
- Typed JSON configuration with explicit validation and unknown-field rejection. No database or external authentication, session, or rate-limiter service.

## Packaging and distribution

- Build one static executable with `CGO_ENABLED=0` through `go run ./scripts/build`; HTML and CSS travel with the binary.
- Package the executable in a multi-stage Docker image with a distroless static runtime. Keep build metadata embedded in the binary rather than accepting runtime relabeling.
- The GitHub Release workflow tests and publishes an amd64 image to GHCR. Local builds remain available; merging a PR does not publish a release.
- Follow the release behavior documented in `README.md` and the workflow under `.github/workflows/`. Establish or revise a separate release policy only with human approval.

## Hosting and deployment

- Self-host on an operator-managed server with Docker Compose and an existing HTTPS reverse proxy. SoloID does not provision or manage the proxy.
- Run one long-lived process/replica. Authorization codes and login-failure counters are process-local; clustering and serverless deployment are outside the current design.
- Run the Linux container as UID/GID 65532, with a read-only root filesystem, dropped capabilities, and no-new-privileges. Mount operator configuration read-only.
- Publish HTTP only on loopback by default. Use a trusted private network and firewall restrictions when the proxy is remote; TLS terminates at the proxy.
- HTTP localhost is a development exception, not a production TLS alternative. Forwarded IP headers do not establish authentication or rate-limit identity.

## Development environment

- Use the Go toolchain and modules from the repository root. The race detector requires a C compiler; the shipped static executable does not.
- Use Docker with Compose, curl, and jq for the deployment smoke test. Disposable fixture credentials are for tests only.
- Use `README.md` for setup and operations, and `PLAN.md` for the existing design record. New work-specific intent, plans, progress, and acceptance criteria belong in GitHub Issue bodies through SDLC.

## Testing and quality

- Format Go with `gofmt`; run `go vet ./...`, `go test -race ./... -count=1`, and `go run ./scripts/build` for application changes.
- Run `bash scripts/compose-smoke.sh` for packaging and deployment changes. It builds and starts a disposable Compose deployment and must not overwrite operator configuration.
- Keep HTTP security tests, concurrent replay/login tests, and real-process CLI/reload coverage. Use `coreos/go-oidc/v3` and `x/oauth2` to verify the full client flow through discovery and JWKS. go-oidc cannot verify ML-DSA yet, so ML-DSA ID tokens are verified through discovery and JWKS with `go-jose/v4` instead.
- Preserve the security contract: mandatory PKCE S256, exact callback matching, CSRF/Origin checks, token-type separation, signed-cookie validation, bounded memory and password-hashing concurrency, and generic credential failures.
- Key failed-login limits by normalized email, never by IP. Unknown users undergo the same Argon2id verification work using a dummy hash. Timing diagnostics are separate from deterministic CI assertions.

## Engineering preferences and tradeoffs

- Prefer the standard library and the existing small dependency set over a general-purpose web or identity framework.
- Preserve stable user IDs, credential formats, signed-session compatibility, and protocol URLs unless a reviewed Intent explicitly approves a compatibility change.
- Keep passwords, client secrets, private keys, authorization codes, tokens, and live deployment configuration out of source control and logs. Fixture credentials must remain clearly disposable.
- Keep the deliberately limited v1 scope: no refresh tokens, signup, password reset, second factor, consent UI, dynamic client registration, or token revocation endpoint. Changes to that scope require a separate Intent and human approval.
- Treat OpenID certification and interoperability with individual apps as claims requiring independent verification, not consequences of implementing the protocol endpoints.

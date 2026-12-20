# Resumable OIDC handler bridge (synthetic experiment)

Integrates the in-process native journey checkpoints (`forma::journey`) with
the private Authkestra OP handler bridge. The existing local immediate-login
example is unchanged. This increment is a handler-level test seam, not a new
HTTP route.

The server-side `PendingGrant` owns the original authorization request, native
journey binding and ticket. It checks the local registration and exact callback
before starting the synthetic provider. First poll returns `Waiting` and rotates
the checkpoint; second poll completes the mock identity. No engine call occurs
while waiting, on cancellation, provider rejection, or invalid ticket. Once
the runtime returns a completed identity, the original request is consumed and
passed to the engine. The client cannot resubmit a different request or subject.
The engine continues to own grant validation, PKCE, tokens and signing.

Resumption is not a special case of the journey store's capacity bound: it
calls the same `SyntheticJourney::resume`, which reserves a slot via the
store's `Reservation`/`in_flight` guard before invoking the provider and
releases it on every exit path, exactly like every other journey operation.
`MAX_PENDING` is enforced identically whether a ticket was produced by
`start` or by a prior `resume`.

Tests exercise pending/complete, old-ticket rejection, cross-transaction
binding, cancellation, provider denial, wrong client/callback, original
state/nonce/PKCE, independent signature verification, code replay, and that
resuming an admitted journey still respects the shared capacity bound.

Not yet implemented: engine request preflight before starting provider work,
durable storage integration, production providers or release gates. The
provider is a deterministic two-poll fixture, not actual e-ID approval. The
existing candidate dependency audit is still a blocker; this experiment adds
no new dependencies and must not be exposed publicly.

## Loopback browser increment

The actual local example now exercises the same pending-request envelope as
the handler tests, through a real local HTTP continuation. It checks the
loopback host, same-origin navigation and POST Origin, uses a random
HttpOnly SameSite=Strict cookie plus a rotating one-use form token, bounds
pending requests and expiry, and rejects stale or foreign continuations. The
fixture uses HTTP loopback only; do not expose publicly. The browser signs in
through two mock provider polls and independently verifies the signed OIDC
token, original nonce and state, PKCE exchange and replay. The test
deliberately submits an invalid and stale continuation token before approval
completes. Full protocol preflight, real provider calls, durable storage,
HTTPS production sessions, and dependency security remain unimplemented or
blocked. No public SDK or engine adoption.

# Issuer publication client

`NewPublisher(ctx, PublisherConfig)` constructs a dedicated static service-mTLS
client for canonical `POST /outgate/session-revocations`. It starts no worker,
uses no SQLite store and grants no issuer permission. The normative request,
receipt, errors, CAS and retention contract belongs to the gateway
[session-revocations specification](https://github.com/solodyagin/outgate/blob/main/docs/session-revocations.md).
Wire types/codecs remain in `protocol/v1`; tunnel wire and SQLite schemas do not change.

Configure a fixed HTTPS endpoint, explicit ServiceID/TrustDomain, independent
nonzero Epoch, server roots, service certificate/software key, public GrantID,
trusted CredentialExpiresAt, positive MaxActive1…1000 and optional Timeout≤2s
(default2s). No endpoint/query/userinfo/escaped path override is accepted. Roots,
certificate DER and private key are detached snapshots using the same validation
as Synchronizer: a current canonical service/instance SPIFFE leaf of lifetime≤24h
and matching RSA2048…8192 / P-256/P-384/P-521 / Ed25519 key. TLS1.3 and normal
hostname/CA verification are mandatory; expiry is capped by the certificate.
Constructor ctx bounds construction only; Shutdown owns the subsequent lifecycle.

`Publish(ctx, operationID, v1.SessionRevocationRequest)` makes at most one HTTP
attempt. The application supplies and durably retains the canonical UUIDv7 key and
complete payload before sending. Epoch must equal the independent configuration;
CAS is explicit and must come from a separately authorized own-scope GET or trusted
revision provider. The client never resets epoch, refreshes CAS, chooses an issuer
or audience, shortens retention, generates keys or initiates automatic retry.
Key age≤30days/future≤30s is checked locally. A past item expiry remains encodable
because an exact committed retry may recover its original receipt after expiry;
the server decides whether the operation already committed and rechecks authority.

HTTP/1.1 uses fresh connections, disabled keep-alive and a non-rewindable nonempty
request body (`GetBody=nil`), including when Idempotency-Key is set. HTTP/2 stream
retries, redirects, environment proxies, cookies, compression, HMAC/JWT credentials
and configurable RoundTrippers are unavailable. A failed operation is never
resent by the client. A later explicit Publish is a new attempt chosen by the
application; preserve the same key/body for an ambiguous prior command.

Only a complete verified response with application/json, no-store, bounded
headers (32KiB/100 fields), body≤8192, no compression/ETag/trailers and successful
Read/Close can provide a result. Truncated HTTP framing fails even if the bytes
contain complete JSON. A receipt must bind exact key/epoch and original CAS+1
(including the uint64 maximum as a result). It is not a current global GET cursor.

Error handling:

- ErrConfig means invalid local configuration/command/window; no command is sent.
- ErrInUse means the owned active limit is full; admission never queues.
- ErrUnavailable before HTTP attempt means closing/canceled/expired local authority.
- `*PublicationError` exposes only Code() and StatusCode() from a strict safe error
  document with the normative mapping. 429/503 require Retry-After:1; 405 requires
  Allow:POST. Only revision_conflict proves the committed key was absent and CAS
  failed; the application may then explicitly refresh and initiate a new command.
- ErrPublicationUncertain covers every other failure after attempting HTTP,
  including connection loss, TLS/timeout/cancellation, wrong receipt binding,
  malformed/native errors or late/failed cleanup. It does not imply failure to
  commit. Preserve the command; never infer that a replacement key is safe.

Returned errors contain no URL, body, raw issuer/user identifiers or credentials.
There is no operation lookup or built-in persistence of pending commands. The
application must not turn a generic error handler into automatic POST/key retry.

Timeout takes the minimum with caller/certificate/credential deadlines. Absolute
deadlines are checked after I/O cleanup and decoding, even if a cancellation
timer is delayed by the scheduler. Admission
is retained through actual response Read/Close and asynchronous upload Close.
Cancellation/timeout never creates replacement workers or releases a live owner.
`Shutdown(ctx)` stops admission, cancels attempts and waits for cleanup; a shutdown
timeout retains ownership, and a later Shutdown may finish after cleanup. For
static credential rotation, finish the old publisher and construct a fresh one;
the stable actor/key/payload can recover the same receipt under current authority.

The client does not implement issuer policy/profile/permanent retirement/health
providers, bootstrap/import, credential sync, active user-flow termination or a
production launcher. Publication success and eventual recipient synchronization
remain separate boundaries.

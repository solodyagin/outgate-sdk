# Credential HTTPS synchronizer

`NewCredentialSynchronizer(ctx, CredentialSyncConfig)` явно привязывает одного
producer owner к borrowed [CredentialSQLite](credential-sqlite.md). Конструктор
не выполняет fetch и не запускает worker. Это отдельный scope=credential по
[нормативному контракту](https://github.com/solodyagin/outgate/blob/main/docs/credential-revocations.md);
user SQLite/Synchronizer не принимают credential responses.

## Trusted configuration

Задайте Store, fixed Endpoint `https://host[:port]/outgate/revocations` без query,
escaped path, fragment или userinfo, explicit ServerRoots, TrustDomain, static
Certificate/private key, canonical public GrantID и trusted CredentialExpiresAt.
Корни и software key/chain копируются; поддерживаются те же bounded RSA/ECDSA/
Ed25519 credentials и exact service SPIFFE identity, что у [user sync](README.md).
Certificate service должен совпадать с recipient store; lifetime≤24h, current
NotBefore/NotAfter и key matching обязательны. Deadline credentials — минимум
provisioned grant expiry и certificate NotAfter, не срок из response.

TLS1.3, configured CA/hostname и service mTLS обязательны. Нет system-root fallback,
redirect, environment proxy, compression, cookies/JWT/HMAC secrets, arbitrary
RoundTripper/TLS callbacks или выбора authority из ответа. HTTP/1.1 connections
не переиспользуются; implicit stale-connection retry не используется. GET содержит
только scope=credential и при пригодном committed state exact cursor/epoch;
public grant ID идёт в X-Outgate-Deployment-Grant-ID. Recipient задаётся verified
TLS identity на gateway, а не caller/target hints или service query.

## Sync / Run / failure recovery

`Sync(ctx)` делает одну попытку GET→strict Decode→atomic durable Apply, без retry.
`Run(ctx)` блокирует предоставленный приложением worker: immediate attempt, затем
последовательные polls start-to-start. Interval default2s, только уменьшение;
Timeout default2s, ≤2s и ≤Interval. Overdue attempt не создаёт очередь/catch-up
workers. Sync и Run не перекрываются. Network/Run/shutdown engine общий с user
профилем, но store binding/codecs/interval cap/freshness и permanent merge раздельны.

Response должен иметь200, verified TLS1.3, exact application/json, no-store,
без Content-Encoding; headers ограничены32KiB, body≤65536 bytes, включая unknown
Content-Length. Read и Close заканчиваются до Decode/Apply. Strict credential
codec отвергает user scope, malformed/unknown/duplicate fields, oversize и
неканонические targets. Проверяются exact recipient/epoch, Full/Delta request
binding, base cursor, отсутствие gap и original whole-second freshness≤5s.
Store дополнительно проверяет trusted owner filter, monotonic cursor/observed,
quota, WAL/FULL и file/clock fences. Full omission никогда не снимает tombstone.

Любой fetch/decode/read/close/write/cancel failure закрывает freshness и требует
нового Full; старые tombstones сохраняются. Epoch не принимается из network.
Generation фиксируется **до fetch**: independent Invalidate в процессе запроса
не снимается поздним Full. Это также проверяется для shared user engine.
Request context ограничен parent, Timeout и исходным credential hard deadline.
Deadline callback инвалидирует store независимо от занятого SQL gate или ещё
зависшего Read/Close. Ошибки Sync sanitized (ErrUnavailable), без URL/headers/body/
credentials; Run продолжает bounded polling, readiness читается через store.

`CheckCredential` и Position дополнительно ограничены static source credential
expiry даже если после успешного Sync больше не вызывался polling. Lease не
начинается заново при получении/Apply/Check. Expiry не удаляет постоянные отзывы.
CheckCredential остаётся revocation-only проверкой одного target плюс owner-wide
service tombstone; все остальные credentials/permissions/hard deadlines caller
проверяет независимо.

## Ownership и Shutdown

Пока synchronizer владеет store, второй constructor, внешний Apply и store Close
возвращают ErrInUse. Constructor требует fresh Full, включая новый owner после
Shutdown; текущий store/source не заменяется автоматически. Invalidate остаётся
nonblocking failure fence для trusted composition, без producer authority.

`Shutdown(ctx)` инвалидирует свежесть, отменяет HTTP и ждёт **actual** Sync/Run/
Read/Close/Apply cleanup, затем освобождает borrowed store. Timeout сохраняет
owner и запрет replacement attempts. Повторный Shutdown после cleanup допустим;
старый завершённый handle не инвалидирует нового owner. Для static rotation
завершите старый owner, создайте новый с новыми credentials и выполните Full.
После Shutdown отдельно join-ите borrowed CheckCredential callbacks перед Close.

API не включает автоматический credential provider/rotation, policy/readiness
composition, per-call/renewal/registration wiring или native stream termination.
Actual5s close при credential revoke/unavailable и production CLI/ACL/load/
power-loss acceptance остаются отдельной работой. mTLS integration с fixtures
проверяет fetch/store semantics; gateway integration проверяется в его repository.

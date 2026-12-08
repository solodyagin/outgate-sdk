# Durable recipient user revocations

`revocation.SQLite` хранит issuer-scoped отзывы `sid`, `jti` и `issuer_key` для
одного recipient service. `CheckUser` подключается непосредственно к
`delivery.RuntimeAuthorityConfig.CheckUser`. Он не проверяет JWT signature,
caller credentials, registration/policy, key health или replay readiness: эти
независимые проверки остаются обязательными в verifier/runtime binder.

## Provisioning и lifetime

Задайте dedicated локальный `Path`, точный `ServiceID`, независимо provisioned
32-byte `Epoch`, `Capacity` (1…1000000) и `MaxBatch` (1…4096, ≤Capacity).
`InitializeSQLite` создаёт только новый файл0600; существующие DB/sidecars не
перезаписываются. `OpenSQLite` требует существующие DB/WAL, WAL/FULL, ожидаемые
version/service/epoch/capacity, integrity и clock watermark. DB/WAL identities
проверяются во время работы; их потеря/замена блокирует текущий store.
Используйте закрытый каталог на локальном диске и защищайте DB/WAL/SHM/owner.

Один владелец обозначается exclusive-create `.owner`. Повторный Open закрыт.
После аварии owner остаётся: остановите все процессы-владельцы и выполните
явную процедуру восстановления перед удалением stale owner. Store сам его
не крадёт и не определяет владельца по PID. После успешного `Close` owner
удаляется. Перед Close остановите sync worker и дождитесь `Handler.Shutdown`,
чтобы не закрыть store под действующими callbacks. Каждая операция сериализована
с context-aware gate и bounded SQLite busy wait; фоновых workers/queues у store нет. Пока Synchronizer владеет store, Close
и внешние Apply возвращают ErrInUse; сначала завершите Shutdown synchronizer.

## Trusted snapshots и delta

`Update` — локальный typed input, **не HTTPS/wire codec**. Источник обязан заранее
проверить mTLS/полномочия authority, recipient filtering, полноту snapshot,
epoch/cursor и сроки удержания отзывов. Не создавайте положительный snapshot
из отсутствующего ответа, кеша неизвестной свежести или состояния другого service.

На каждом Open требуется свежий полный `Full` snapshot, даже если cursor и записи
уже сохранены. `Position` возвращает committed uint64 cursor/epoch и FullRequired,
но не разрешает запросы. Delta требует exact `BaseCursor`, неубывающий cursor и
ObservedAt; heartbeat с прежним cursor допускается только без entries. Full также
не может откатывать cursor/ObservedAt. Gap, неверный epoch, malformed input,
quota/write error или истёкшая freshness закрывают допуск; восстановление требует
Full. Новый authority epoch provision-ится отдельно с новым DB и полным snapshot,
не берётся автоматически из сетевого ответа.

`ObservedAt` не может быть в будущем; `ValidUntil` должен быть future и не позже
ObservedAt+30s. Источник синхронизирует user revocations не реже15s по ТЗ; explicit Synchronizer
реализует fetch/scheduler, gateway HTTPS endpoint остаётся отдельной интеграцией. Нет пригодного snapshot — нет user
lease. Обновления cursor/entries atomic WAL/FULL; ambiguous commit ломает текущий
store. Clock watermark сохраняется при Apply и успешном CheckUser; rollback
закрывает допуск до достижения сохранённого времени. Как и replay store, это не
доказательство против восстановления всей установки вместе с внешним evidence.

Full snapshot сливается с уже известными неистёкшими отзывами: omission или
сокращение ExpiresAt не восстанавливает отозванные права. Отзывы удаляются только
по expiry (до4096 rows за Apply). Batch и общая capacity ограничены; при превышении
нет eviction живых отзывов. Полный snapshot обязан помещаться в MaxBatch; paged
snapshot assembly/atomic publication пока не реализованы. Записи не содержат
JWT, credentials или HMAC secrets; строки issuer/ID ограничены до SQL writes.

`CheckUser` принимает только уже verified `delegation.Identity`, сверяет exact
target service и проверяет issuer+sid/jti/key. Возвращаемый lease ограничен
snapshot ValidUntil и identity.ExpiresAt. В delivery binder дополнительно действует
lease≤5s и исходные hard bounds. Отзыв даёт ErrRevoked; stale/missing/corrupt state
даёт ErrUnavailable. Ошибки не раскрывают входные identity/секреты.

Проверки включают SQLite clean/crash restart, retained owner, uint64 cursor,
atomic rollback при write failure, scope/issuer isolation, gap/epoch/stale/quota,
WAL/DB loss/replacement, clock rollback, concurrent reads/updates и реальный
signed reverse HTTP3 user revoke через delivery binder. Power-loss, native Windows
runtime, storage load и полный production revocation transport остаются отдельно.

Wire user-профиль теперь задан нормативным gateway `docs/revocations.md` и
локальным `docs/user-revocations.schema.json`; строгий codec находится в
`protocol/v1` (`DecodeUserRevocationsResponse`/`EncodeUserRevocationsResponse`).
Он не аутентифицирует источник и не переводит ответ в trusted Update.
Gateway HTTPS endpoint и credential revocations остаются отдельной работой.


## Explicit HTTPS synchronizer

`NewSynchronizer(ctx, SyncConfig)` привязывает ровно одного owner к SQLite.
Endpoint — фиксированный полный `https://host[:port]/outgate/revocations` без
query, userinfo, escapes пути и fragment; он берётся из trusted deployment,
никогда из ответа. ServerRoots обязательны и клонируются. Certificate — static
service mTLS software key (RSA2048…8192 / standard P-256/P-384/P-521 / Ed25519);
chain/key копируются. Leaf требует единственную canonical URI
`spiffe://<TrustDomain>/service/<store ServiceID>/instance/<id>`, lifetime≤24h
и актуальные NotBefore/NotAfter. GrantID — public canonical base64url ID,
не сырой deployment secret; CredentialExpiresAt — trusted grant hard deadline.
TLS1.3, hostname/CA verification обязательны. Произвольные TLS callbacks,
RoundTripper, redirect, environment proxy, cache, compression и fallback не
настраиваются. HTTP/1.1 connections не переиспользуются: каждый attempt заново
проверяет TLS и не получает implicit stale-connection retry транспорта.

Конструктор не запускает worker. `Sync(ctx)` делает один GET; `Run(ctx)` вызывается
самим приложением и блокирует его выделенный worker, выполняя immediate attempt
и последовательные polls start-to-start Interval (default15s, можно уменьшить).
Timeout default2s, ≤2s и ≤Interval; HTTP context также ограничен сроком credential.
Ошибки не запускают immediate retry или catch-up queue: следующий poll запрашивает
Full после неуспешной попытки. Manual Sync и Run не могут перекрываться. Ошибки
Sync sanitised (ErrUnavailable), без URL/headers/body/certificate/claims в тексте;
Run продолжает bounded polling, состояние допуска читается через store Position
и CheckUser, не через факт работающего worker.

Запрос содержит только scope=user и, при свежем committed state, exact cursor и
independently provisioned epoch. Service ID нельзя выбрать через query. Публичный
grant ID идёт в X-Outgate-Deployment-Grant-ID, без Cookie/JWT/HMAC secrets. Fetcher
требует200, exact application/json и no-store, verified TLS state, bounded headers
и body≤65536 bytes (включая неизвестный Content-Length). Body.Read и Close должны
успешно закончиться до Decode/Apply. Никакой redirect/304/partial/error не обновляет
lease. Проверяются strict codec, exact service/scope/epoch, Full/Delta request
binding, base cursor, отсутствие gap, observed_at≤local now<valid_until. SQLite
повторно проверяет monotonic cursor/watermark, stale recovery, batch/capacity и
атомарно коммитит записи/cursor. На каждом Open и новом Synchronizer нужен Full;
known live revocations сохраняются при Full omission и любых сетевых ошибках.

Любая attempt failure, deadline/cancellation (даже при blocked Body.Close),
завершение Run или Shutdown закрывают user freshness через
atomic invalidation generation, независимо от занятого SQLite gate. In-flight
Apply/CheckUser не могут снять более поздний отказ. Следующий пригодный Full
восстанавливает свежесть; epoch автоматически не меняется. SQLite schema/fixtures
не менялись, invalidation process-local: каждый Open всё равно требует новый Full.

`Shutdown(ctx)` отменяет I/O и ждёт actual Sync/Run/Read/Close/Apply cleanup, затем
освобождает borrowed store. Timeout сохраняет ownership и fail-closed состояние;
повтор Shutdown после cleanup допустим. Нельзя закрывать store, пока Shutdown не
завершён; после этого отдельно дождитесь borrowed CheckUser handler callbacks.
Старый повторный Shutdown не инвалидирует нового source owner. Для ротации
static credentials завершите старый Synchronizer и создайте новый с fresh Full.
Автоматический credential provider/renewal, readiness wiring и issuer publisher
health этим API не реализованы. `CheckUser` по-прежнему не даёт credential/grant,
registration, policy, JWT signature или replay authority. Credential sync≤2s/
close≤5s требует отдельного источника и runtime проверки; user polling его не
заменяет. Gateway GET/POST endpoints реализуются в отдельном repository; production
authority wiring и end-to-end production acceptance остаются незавершёнными.

## Issuer publisher

`NewPublisher` / `Publish` / `Shutdown` предоставляют отдельный owned fixed-HTTPS
service-mTLS command client без store, автоматического retry или генерации key.
См. [publisher API](publisher.md): explicit epoch/key/CAS, strict safe errors и
receipt binding, uncertain commit handling, ≤2s deadline и actual I/O ownership.
Он не заменяет Synchronizer и не предоставляет issuer scope/retirement authority.

Credential wire profile задан отдельно в gateway docs/credential-revocations.md,
локальной docs/credential-revocations.schema.json и protocol/v1 codec. User
SQLite/Synchronizer не принимают credential response. Отдельный
[CredentialSQLite](credential-sqlite.md) хранит permanent credential tombstones с
freshness≤5s, immutable trusted owner filter и Full recovery. [Credential HTTPS synchronizer](credential-sync.md) имеет отдельный producer
owner, Interval≤2s и Timeout≤2s. Per-call/renewal/registration wiring и actual5s
native termination остаются отдельной работой. Gateway source/GET реализованы в другом repository.

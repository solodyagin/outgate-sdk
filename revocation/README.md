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
с context-aware gate и bounded SQLite busy wait; фоновых workers/queues нет.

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
ObservedAt+30s. Источник синхронизирует user revocations не реже15s по ТЗ; scheduler
и HTTPS endpoint этим пакетом не реализованы. Нет пригодного snapshot — нет user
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
HTTPS endpoint/fetcher/scheduler и credential revocations остаются отдельной работой.

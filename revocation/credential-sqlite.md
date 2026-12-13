# Durable recipient credential revocations

`CredentialSQLite` — отдельное локальное хранилище permanent credential tombstones
по [нормативному профилю](https://github.com/solodyagin/outgate/blob/main/docs/credential-revocations.md).
Существующие `SQLite`, `CheckUser` и `Synchronizer` остаются user-only. Их файлы
и typed updates нельзя использовать как credential authority. Новый store сам не
запускает fetch/polling; [CredentialSynchronizer](credential-sync.md) включается
отдельно. Rotation и native runtime cancellation остаются у composition.

## Provisioning и ownership

`InitializeCredentialSQLite(ctx, CredentialSQLiteConfig)` создаёт только новый
файл0600 с отдельными credential tables/schema1. `OpenCredentialSQLite` принимает
только существующий DB/WAL, WAL/FULL, matching service/epoch/config manifest и
валидные bounded stored targets. Нет auto migration, empty repair или подмены
legacy user DB. Failed provisioning оставляет файлы для inspection/recovery.

Config требует Path, exact recipient ServiceID, independently provisioned nonzero
32-byte Epoch, полный trusted Owners filter (1…64 unique service IDs, включая
recipient), Capacity1…1000000 и MaxBatch1…4096≤Capacity. IDs canonical ASCII≤64.
Owners копируются/сортируются; manifest hash фиксирует recipient/owners/capacity/
batch. Reordering разрешён; изменение owner set/quota/epoch отвергается при Open.
Filter update/import/recovery — будущая explicit authorized maintenance, не startup
подмена config. Источник обязан выдавать полный snapshot для этого exact filter;
хранилище не выводит permissions или completeness из отсутствующих entries.

Dedicated protected local directory и OS ACL остаются обязанностью deployment.
Exclusive-create `.owner` запрещает второй process owner; файл сохраняется после
crash. Store не крадёт owner по PID/TTL. Перед explicit stale-owner recovery
остановите прежний процесс и подтвердите independent recovery evidence. Clean
Close ждёт операции и удаляет только свой owner file. Пока CredentialSynchronizer владеет store, внешний Apply/Close запрещён
(ErrInUse); сначала завершите его Shutdown. Перед Close остановите и
join-ите производителей/проверки. DB/WAL/owner file identities фиксируются при Open,
включая lazy Windows file IDs, и проверяются до/после положительных операций.
File loss/replacement permanently ломает текущий instance; Open не repair-ит DB.

## Trusted Apply и permanent merge

`CredentialUpdate` — trusted in-process input, не wire decoder или доказательство
mTLS/authority. Producer самостоятельно проверяет URL/CA/credentials, exact
recipient/scope/epoch, Full/Delta request binding и source completeness, затем
передаёт timestamps/cursor/entries. CredentialEntry — SDK protocol/v1 entry,
содержит только kind/service_id/value и никогда credentials/secrets/expiry.

На каждом Open требуется свежий Full. Delta имеет exact committed BaseCursor,
неубывающий cursor/ObservedAt; heartbeat с прежним cursor только пустой. Full
имеет BaseCursor0 и также не откатывает committed cursor/ObservedAt. Gap, чужая
epoch, duplicate/invalid/foreign-owner entries, batch/capacity/write/clock error
закрывают freshness и требуют Full recovery. Epoch не принимается из network.
Whole-second times ограничены профилем; observed_at≤now<valid_until≤observed_at+5s.
TTL не начинается заново при Apply, Check или получении ответа.

Apply атомарно WAL/FULL merge-ит entries/cursor/observed/clock. Все tombstones
постоянны внутри epoch: Full omission, passage of time, credential expiry и
restart их не удаляют. Нет eviction/cleanup/pagination. Полная capacity допускает
повтор известных entries, но новый distinct target сверх quota откатывает всю
mutation, включая cursor. Ambiguous commit ломает текущий instance; нельзя
считать сетевую ошибку доказательством отсутствия durable tombstone.

`Invalidate()` атомарно закрывает freshness без ожидания SQL gate. Это failure
fence, не background worker. Каждая failed Apply, включая cancel при занятом gate,
инвалидирует поколение. Deadline callback выполняет fence даже если operation ещё
не вернула cleanup; живой owner не освобождается раньше фактического завершения.
In-flight Apply/Check не снимает более позднюю invalidation. Новый trusted Full
восстанавливает freshness. Store имеет context-aware gate и operation budget≤2s;
parent deadline только сужает его. Очереди replacement workers не создаются.

## Проверка и границы

`CheckCredential(ctx, target)` проверяет **один уже verified public target** плюс
owner-wide service tombstone. Kind=service проверяет только owner-wide отзыв:
этого недостаточно для проверки SPKI/serial/grant/HMAC. Caller обязан проверить
каждый relevant credential target обеих legs и независимо подтвердить TLS chain,
service/instance/grant binding, certificate/grant/key expiry, policy, signatures,
key health и replay readiness. Unknown owner/invalid target даёт ErrConfig;
отзыв — ErrCredentialRevoked; stale/missing/failed state — ErrUnavailable.

Положительный результат — только срок revocation-check freshness, ограниченный
исходным authoritative ValidUntil и parent deadline. Он не даёт permissions и
не продлевает другие hard bounds. Clock watermark сохраняется при Apply и
положительном Check; rollback закрывает freshness до нового Full после clock
recovery. Полный rollback установки вместе с external evidence этим не выявляется.
Position сообщает cursor/epoch/FullRequired; stale Position не выдаёт usable lease.
Errors не содержат identifiers, SQL, file paths или snapshot data.

Tests покрывают все5kinds, service-wide matching, owner isolation/config drift,
Full/Delta/heartbeat/uint64 boundaries, permanent merge/restart/actual abrupt
subprocess commit, atomic write rollback/capacity, failed-input recovery, DB/WAL/
owner replacement, malformed scalar bounds, durability/clock/expiry, concurrent
merge и invalidation in-flight. Отдельный [HTTPS synchronizer](credential-sync.md) реализует sync≤2s, strict
credential fetch и actual producer ownership; Check/Position также ограничены
исходным source certificate/grant expiry. Authenticated gateway integration
проверяется в gateway repository. Per-call/renewal/registration wiring и
actual5s native stream termination остаются следующей работой. Production CLI, OS ACL/load/power-loss acceptance не заявляются.

Для renewal probes используйте `CheckCredentialFreshness`: он возвращает original
source bound, а context ограничивает только выполнение операции. Caller обязан
пересечь freshness с original exchange/hard deadlines. `CheckCredential` сохраняет
своё context-capped поведение. См. [incoming delivery adapter](../delivery/credential-authority.md).

### Отмена проверки активного потока

`CheckCredentialFreshness` отклоняет отменённый вызов. Отмена запроса при
ожидании SQL gate не означает сбой общего источника. После захвата gate
операция сохранения clock watermark завершается под исходным абсолютным
deadline (до 2s). При отмене caller положительный результат отбрасывается.
Это позволяет закрыть отозванный поток, сохранив независимую проверку QUIC
или соседнего запроса. Владелец остаётся занят до фактического завершения.
Ошибки SQL, истечение бюджета операции, Invalidate, потеря состояния или
неопределённый commit по-прежнему закрывают доступ. Правила Apply, Position
и обычного CheckCredential не меняются.

# Incoming credential authority

`RuntimeAuthorityConfig.CheckCredential` явно включает credential revocation
checks в `BindRuntimeRenewal`: после HMAC/expected binding/Authorize, до replay
commit/dispatch и при каждом renewal. Handler по-прежнему требует bounded
SecurityRenewal, NativeExpiry и current Lookup. Ни один checker не заменяет
TLS/grant/registration/policy/key-health/replay checks из Lookup.

Привяжите borrowed `CredentialSQLite.CheckCredentialFreshness`. Probe context
ограничивает SQL/I/O и проверяется до положительного возврата, включая absolute
deadline после cleanup; возвращается исходный authoritative snapshot bound.
Binder пересекает его с original exchange/credential bounds. Обычный
`CheckCredential` дополнительно ограничивает lease переданным context; он остаётся
для обычных admissions. Deadline renewal probe ограничен предыдущим lease,
поэтому использование обычного CheckCredential в probe не позволяет продлевать
exchange. Freshness не начинается заново при Check или renewal.

## Trusted role mapping

Когда checker включён, Lookup обязан вернуть `AuthorityState.Credentials` как
часть coherent current state: PeerOwner, SignerOwner, recipient SPKI/serial/public
grant ID и оба certificate/grant hard expiry. Recipient evidence должно относиться
к exact accepted local registration из query.Binding. Binder не располагает
локальным private certificate или grant authority и сам этого соответствия не
доказывает: его проверяет trusted runtime backend. Zero/incomplete/malformed
state fail closed. Нельзя создавать эту структуру из HTTP hints или пустого кеша.

PeerOwner обозначает owner **проверенного transport certificate**. SignerOwner
обозначает owner принятого gateway HMAC key; они могут отличаться от logical
Binding.Caller и друг от друга. Маппинг задаётся trusted peer/signing configuration,
не header caller или unverified key ID. AuthorityQuery передаёт fingerprint и
canonical serial фактического verified TLS leaf; key ID и secret fingerprint
зафиксированы после HMAC verification. Сертификат требует positive serial≤256 hex
bytes перед конвертацией. Target IDs проверяются SDK credential codec helpers.

Фиксированный набор проверок содержит:

- actual peer SPKI и certificate serial под PeerOwner;
- принятый HMAC key ID под SignerOwner;
- verified forwarded caller grant ID под Binding.Caller;
- recipient registration SPKI, serial и grant ID под Binding.Target.

Каждый store check также проверяет owner-wide service tombstone. Оригинальные
caller TLS/SPKI/serial принадлежат предыдущей gateway admission leg и отсутствуют
в forwarded request; binder не выдумывает их из headers. Gateway обязан независимо
проверять предыдущую leg. Исходящий HTTP и QUIC registration admission требуют
собственных adapters и этим API не подключаются.

## Immutable authority и native expiry

При binding фиксируются public credential identities/owners; смена любого из них
во время exchange запрещена, как и существующая смена session/key/binding/peer.
Нельзя подменять credential, owner или регистрацию для обхода отзыва. Original
recipient certificate/grant deadlines становятся hard bounds; последующие shorter
bounds только сужают их, более поздние snapshots не продлевают. Source lease
пересекается со всеми независимыми runtime, certificate/JWT и parent bounds.

ErrCredentialRevoked переводится в ErrForbidden; stale/unavailable/malformed/
failed checker даёт ErrUnavailable без identifiers/SQL/секретов. Missing checker
при непустом credential evidence также отказывает. Nil checker с legacy zero
credential state сохраняет прежний контракт: весь credential enforcement остаётся
обязанностью Lookup; это не автоматическое включение нового backend.

Первый отрицательный check предотвращает replay commit и dispatch. Renewal не
повторяет rate/signature/nonce/business dispatch. Existing native expiry прекращает
затронутый stream независимо от зависшего checker; callback/handler ownership
сохраняется до actual cleanup. Перед освобождением borrowed stores завершите и
join-ите handler Shutdown, затем producer Shutdown и store Close.

Tests проверяют все7targets/4owner-wide services, malformed/incomplete/replaced
state, retained hard bounds, pre-replay deny и actual reverse HTTP/3 SSE:
healthy renewal, durable HMAC/caller grant/recipient grant revoke, unavailable
source и blocked Lookup сбрасывают stream≤5s, без повторного admission/nonce/
dispatch и без освобождения живого checker. Это SDK enforcement с explicit test
runtime evidence; production provider/composition, исходящие/registration paths,
полная HTTP/WS/SSE/QUIC5s acceptance и production CLI остаются отдельной работой.

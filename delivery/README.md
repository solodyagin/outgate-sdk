# Проверка подписанной доставки

`delivery` объединяет production `httpsig` и `delegation` на исходных публичных metadata запроса. Поддерживаются оба leg: outgatecall на service listener gateway и outgategateway на стороне получателя. `Verifier` работает с метаданными. Для подписанных запросов к получателю `NewHandler` соединяет проверку с HTTP-обработчиком и replay store.

`New(Config)` фиксирует leg, копирует logical attribute → header mapping и принимает общий thread-safe JWT verifier. Указанные headers проходят тот же allowlist, что `httpsig`; имена нормализуются в lower-case, aliases/reserved names запрещены. JWT может отсутствовать только для background-only verifier: user delivery в таком случае отклоняется. Development fallback отсутствует.

`Verify(request, key, expectedBinding, now)` сначала выполняет bounded profile/HMAC/time verification, затем проверяет ожидаемые caller, target и deployment grant ID. `Key` должен быть заранее выбран по доверенному leg/caller configuration после transport identity/grant checks. Expected binding берётся из аутентифицированного состояния, а не из самих HTTP headers.

`Config.Issuer` вместо `Config.JWT` явно подключает managed `delegation.Issuer`;
одновременное задание обоих запрещено. `Verify` сохраняет local-only поведение.
`VerifyContext(ctx, request, key, expectedBinding)` использует текущее wall time
и после HMAC/expected binding проверяет JWT через issuer: unknown kid при usable
initial snapshot может вызвать bounded HTTPS refresh с общим source gate≥30s.
Initial/expired cache не восстанавливается запросом; malformed/foreign/known-kid
failures не запускают fetch. После issuer check вся доставка проверяется повторно
локально с текущим временем, включая HMAC/JWT expiry и header/claim equality.
Nil/canceled/expired context отклоняется; наружу возвращается только ErrDelivery.
Обновление не резервирует nonce и не повторяет business request.

`NewHandler` при `Config.Issuer` использует этот путь с admission context≤5s,
ограниченным также parent context и peer certificate expiry. Prepare остаётся до
verification, Authorize/replay/dispatch — после неё. При `Config.JWT` сохраняется
локальная проверка. Composition владеет Refresh/Run/Shutdown и join-ит handlers
перед освобождением issuer; verifier не запускает workers и не владеет source.
Issuer health не заменяет current grant/policy/credential/user revocation checks.

Для outgategateway дополнительно обязательны точные зарегистрированные instance/version/normalized mount prefix. Проверяется segment match исходного публичного path с prefix; root `/` допустим. Проверка выполняется до strip, без изменения path/query или повторной JSON canonicalization подписанных значений. Outgatecall не принимает gateway tuple в expected binding. Route permissions/revision/canary/active instance state проверяет вызывающий runtime отдельно.

У user delivery issuer JWT проверяется независимо: actual caller/target, claims и время. Raw user ID и attributes должны точно совпасть с mapped claims; roles сравниваются как декодированный массив с сохранением порядка. JSON Unicode escapes не меняют семантику роли, но их подписанные bytes сохраняются. Отсутствующий/лишний mapped attribute и claim без header mapping отклоняются. Поля/manifest/размеры сначала проверяет `httpsig`, поэтому частичная подпись или неполный user context не могут превратиться в background mode. Новая user delivery после фактического JWT exp запрещена, даже если криптографический verifier допускает clock skew.

Успешный `Verified` содержит owned user context и identity без raw JWT; getters не возвращают mutable внутренние slices/maps. Background возвращает `User()/Identity()` с false и не создаёт пользователя `system`. `Binding()` возвращает ожидаемую проверенную tuple; `HopLimit()` — аутентифицированное входящее значение 1…8. `client` уменьшает этот hop limit при следующем production-вызове из того же контекста.

`Signature()` возвращает cryptographic proof для существующего `httpsig.Verified.Reserve`. Verify сам не резервирует nonce: transport/caller/grant, route/delegation/revision и актуальные user/session/revocation checks должны успешно завершиться до durable reserve, а reserve — до dispatch. Если проверки заняли время, повторите Verify с текущим временем и security gates перед Reserve. Нулевой Verified не может зарезервировать nonce. Replay store не должен удалять reservation после downstream failure; production требует SQL durability, capacity transaction и recovery barrier. In-memory store в тесте проверяет порядок/duplicate rejection и не является production backend.

```go
verifier, err := delivery.New(delivery.Config{
    Leg: httpsig.Gateway,
    AttributeHeaders: map[string]string{"tenant_id": "x-user-tenant-id"},
    JWT: issuerVerifier,
})
// Обработайте err. Сначала проверьте transport identity/grants и выберите key.
verified, err := verifier.Verify(originalPublicMetadata, trustedGatewayKey,
    authenticatedExpectedBinding, time.Now())
// После успешных route/revision/revocation checks и актуализации времени:
err = verified.Signature().Reserve(ctx, durableReplayStore, verifierNamespace, time.Now())
// Только после успешного reserve разрешён handler dispatch.
```

## Подписанный обработчик получателя

`NewSecurityRenewal(RenewalOptions{...})` создаёт общий ограниченный пул:
`MaxActive` обязателен (1…1000000); `Interval`/`Timeout` по умолчанию1s,
можно только уменьшить. Для включения одновременно задайте `HandlerConfig.Renewal`,
`BindRenewal` и `NativeExpiry=true`; неполная конфигурация и zero pool запрещены.
Пул резервируется до Prepare/replay; исчерпание даёт429 с Retry-After:1,
HTTP/1 закрывает connection без drain. Сам пул не запускает фоновых задач.

После HMAC/JWT и Authorize callback `BindRenewal` получает исходные metadata,
verified binding, TLS peer и принятый key. Он возвращает `RenewalAuthority`:
обязательный неизменяемый `ExpiresAt` (минимум trusted session/grant сроков)
и cooperative `Check`. Closure обязана привязаться к исходным peer/SPKI,
grant, HMAC ID **и bytes**, recipient session/registration, пути/методу и
user issuer/sid/jti; retained mutable данные копируются. Check проверяет
текущие policy/revocation/key health/replay readiness, не выбирает новую
сессию/маршрут/ключ и не повторяет rate charge, Prepare, nonce или dispatch.
Это trusted runtime integration contract, а не встроенный revocation backend.

`BindRuntimeRenewal(config, RuntimeAuthorityConfig{Lookup, CheckUser})` устанавливает
готовый binder этого контракта, требует explicit pool/native expiry и запрещает
custom BindRenewal override. Prepare/Authorize сохраняются. Lookup получает
verified binding, SPKI SHA256, исходные method/raw URI и verified user identity;
обязан получить согласованный текущий snapshot из доверенного runtime, проверяя
точные registration/session/grant и policy user/background. AuthorityState
требует active session/grant, разрешённую policy, exact binding/SPKI/HMAC ID и
bytes (сравнение SHA256 fingerprint), непустой session ID и положительные
session/grant/key expiry, current key-health и durable replay-ready deadlines.
Все нулевые/истёкшие значения отклоняются. После первого snapshot session ID
фиксируется; смена key bytes при прежнем ID также отменяет exchange. Исходные
certificate/JWT/session/grant/key сроки не продлеваются новым snapshot.
Для user deliveries обязателен отдельный CheckUser с исходной verified identity
(issuer/sid/jti/issuer key); background не создаёт фиктивного пользователя.
Callbacks не должны повторять rate/signature/nonce/dispatch и обязаны соблюдать
context; Lookup не может заменять проверку key health наличием cached key.

Binder возвращает `RenewalAuthority.FreshUntil`: он дополнительно ограничивает
первый Authorize lease свежестью snapshot ещё до первого renewal tick. Это поле
необязательно для прежних custom binders; если задано, обязано быть future≤5s.
Для CheckUser доступен [revocation.SQLite](../revocation/README.md): durable
issuer-scoped sid/jti/key snapshots и cursor с restart/gap/freshness gate.
[Incoming credential authority](credential-authority.md) явно подключает
CredentialSQLite.CheckCredentialFreshness к admission/renewal, с trusted peer/
signer/recipient role mapping из Lookup. Trusted evidence providers и production
composition остаются работой runtime; binder сам их не создаёт.

Admission и replay остаются ≤5s. Только после commit отдельный exchange context
продлевает freshness, сохраняя исходные certificate/JWT/session/grant/parent
hard bounds. Один sequential checker возвращает future lease≤5s и не позже
hard bound; нулевой, истёкший, чрезмерный lease или ошибка отменяют exchange.
Timeout/expiry отменяет native I/O независимо от возврата checker; поздний
результат не оживляет запрос. Handler сохраняет pool/store ownership до body
cleanup и join checker; зависший checker не заменяется новым worker.
После успешного cleanup native watcher выключается до обычной остановки
controller, чтобы не обрывать финальный transport flush ответа.
Без явного renewal прежний incoming lease≤5s сохранён.

## Обычный публичный HTTP

`PublicConfig.HTTPRenewal` включает продление полномочий на точных
декодированных путях обычного HTTP. Пути SSE и WebSocket задаются отдельно
через `PublicConfig.Session`. Для выбранного пути `PublicHTTPRenewalConfig.Authorize`
вместо обычного callback проверяет транспорт, сессию получателя, grant и
политику метода и маршрута. За одну проверку он возвращает `Binding` без
caller/grant полей и `RenewalAuthority` с обязательным начальным `FreshUntil`,
неизменяемым `ExpiresAt` и проверкой исходных полномочий.

Один слот `SecurityRenewal` удерживается до завершения обработчика, закрытия
тела и возврата проверки. Снимок действителен не более пяти секунд.
При отзыве, устаревании снимка или истечении исходного срока SDK прерывает
только соответствующий поток. Продление полномочий не вызывает обработчик
повторно. Остальные публичные маршруты используют `PublicConfig.Authorize`.

## Управляемое завершение работы

Для самостоятельного сервера используйте `NewManagedHandler(config, next)`,
возвращающий `*delivery.Handler`. После остановки transport вызовите
`handler.Shutdown(ctx)` перед закрытием stores, используемых admission callbacks.
Shutdown навсегда закрывает admission (503 с Retry-After: 1; HTTP/1 закрывает
connection), ждёт фактического возврата активных handlers/callbacks и не создаёт
workers. Отмена ожидания сохраняет ownership; повторный Shutdown разрешён.
Отмена request context сама по себе не означает завершение callback.
После signed commit handler получает потоковую обёртку request body без
предварительного чтения/буферизации. При возврате handler guard закрывает body
и ждёт фактического Close и всех начатых Read, даже если underlying Close
вернулся раньше Read. Concurrent/repeated Close вызывают underlying Close ровно
один раз и получают один результат; Read после начала Close запрещён.
Shutdown сохраняет ownership и при context cancellation/EOF. Некоперативные
Read/Close удерживают guard вместо фиктивного освобождения capacity. Отдельных
cleanup workers/pumps нет. Body нельзя продолжать использовать после handler;
асинхронные response writes остаются ответственностью приложения. Shutdown не
заменяет transport shutdown и не отменяет активные запросы. `NewHandler`
сохраняет прежнюю сигнатуру и использует тот же guard внутри; для явного
управления lifetime выбирайте `NewManagedHandler`.

`HandlerConfig.NativeExpiry` явно включает native I/O expiry: после commit
отмена security/parent context выставляет истёкшие read/write deadlines через
transport ResponseWriter. Поддержка обеих операций обязательна; без неё запрос
получает503 до replay reserve/dispatch. Обёртки writer могут предоставлять
`Unwrap() http.ResponseWriter` (не более16 уровней). Native adapter обязан
реально поддерживать deadlines и безопасные concurrent вызовы; наличие методов
не проверяет корректность произвольного пользовательского writer.
Expiry только ужесточает deadlines при cancellation, не сбрасывает исходные
transport deadlines. Callback завершает оба направления и join-ится до возврата
handler; ownership body/handlers сохраняется. При HTTP/1 deadlines относятся к
connection; HTTP/2 ограничивает affected stream. Для HTTP/3 trusted writer должен
дополнительно предоставлять `AbortStream()`: немедленный concurrent-safe reset
обоих направлений ровно этого stream без освобождения handler/body owners.
`quichttp.Service` предоставляет эту capability без hijacking HTTP framing.
Обычный quic-go ResponseWriter имеет только deadlines и получает503 до replay
reserve/dispatch; presence deadline методов не гарантирует peer reset.
Режим по умолчанию выключен для совместимости с custom writers. Для renewal этот режим обязателен. Без renewal incoming lease≤5s сохранён. Реальные upload cancellation checks
выполнены для native HTTP/1 и HTTP/2; signed SSE дольше5s проверяется на обоих.
HTTP/2 same-connection siblings сохраняются при revoke/blocked checker/cleanup;
reverse HTTP/3 проверяет те же scenarios и signed SSE дольше5s. Обычный HTTP/3
без reset adapter проверяет fail-closed rejection до replay/dispatch.

`delivery.NewHandler` принимает `HandlerConfig` и прикладной `http.Handler`. В SDK Client укажите эту конфигурацию через `client.Config.IncomingDelivery`. Client сверяет target, instance, version и mount с текущей регистрацией QUIC и использует её режим preserve/strip.

- `Prepare` получает TLS 1.3 с проверенной цепочкой peer и bounded метаданные исходного запроса. Callback применяет rate limits, проверяет peer/grant/session и выбирает ключ и ожидаемую привязку из доверенного состояния. HTTP-поля на этом шаге служат только подсказками.
- После проверки HMAC и, при наличии пользователя, issuer JWT, `Authorize` проверяет актуальный маршрут, revision, права делегирования и состояние отзывов. Callback возвращает срок действия решения. Начальный срок ограничен пятью секундами с начала transport admission и временем истечения JWT. Admission, replay commit и активный запрос дополнительно ограничены самым ранним `NotAfter` всех сертификатов исходных verified chains; пустая цепочка, nil, ещё не действующий или истёкший сертификат дают401 до `Prepare`/replay. Это проверяется заново для каждого запроса на переиспользуемом TLS connection. Активный handler получает отменяемый context и должен реагировать на его завершение.
- `ReplayStore.Reserve` должен вернуть успех только после устойчивого commit. Повтор и ошибка подписи дают `401`, запрет политики — `403`, исчерпание caller quota — `429`, недоступность или исчерпание общего replay state — `503` с `Retry-After: 1`.
- После commit `FromContext` предоставляет проверенный контекст и mount. В Client доступны `UserContextFromContext`, `CallerServiceFromContext` и `MountInfoFromContext`. Strip сохраняет исходный query и escaped локальный путь. Прикладной обработчик получает исходные streaming bytes через ownership-обёртку; исходный request/body pointer не заменяется. Служебные Outgate/signature/tunnel headers удаляются перед вызовом обработчика.

Этот вход обслуживает подписанные запросы. [`replay.SQLite`](../replay/README.md) подходит для `ReplayStore` после подготовки verifier namespace и recovery. Gateway service listener, PostgreSQL и источники актуализации отзывов остаются отдельной работой. Вызовы из browser listener, WSS, WebSocket и `BindUserSession` требуют отдельных адаптеров.

Тесты используют actual HMAC/RS256 signatures для обоих legs: background/user, Unicode roles, semantically forged signed claims/headers, binding/strip/mount mismatch, exact attribute representation, config/result ownership и отдельный replay reserve. `FuzzDeliveryUserEquality` проверяет, что корректный HMAC не позволяет изменить user claims.

## Один handler для внешних и подписанных запросов

`HandlerConfig.Public` явно включает обычные внешние HTTP-запросы в том же
`NewHandler`/`NewManagedHandler`, который обслуживает signed delivery. По умолчанию
поле nil и поведение остаётся signed-only. Требуются `NativeExpiry=true` и
preserve-монтирование. Для защищённых SSE-маршрутов доступна явная
[привязка публичной сессии](public-session.md). Upgrade/CONNECT и trailers
отклоняются.

`PublicConfig.Authorize(ctx, peer, metadata)` — отдельная обязательная authority.
Она проверяет точный verified gateway, актуальную recipient session/grant,
разрешение публичного маршрута и свежесть credential state. HTTP metadata остаются
подсказками. Успех возвращает recipient Binding (target/instance/version/prefix,
без Caller/GrantID) и lease не более 5 секунд. Конструктор не создаёт providers,
не превращает TLS handshake в разрешение и не вызывает callback. Ключи, grant,
policy, replay и ревокации подписанного пути сохраняют прежний контракт.

Любой `Signature`, `Signature-Input`, `X-Outgate-*`, `X-User-*` или настроенный
attribute header направляет запрос только в строгий signed middleware, включая
пустые поля. Конфигурация публичной SSE-сессии запрещает signed-доставку на
зарезервированных путях. Ошибка проверки никогда не повторяет запрос через public ветку.
Public admission не резервирует signature nonce и не устанавливает signed user
или caller. `PublicFromContext` возвращает отдельно авторизованные координаты;
`FromContext` для такого запроса не подтверждает signed delivery. Прикладная
аутентификация внешнего пользователя по-прежнему принадлежит приложению.

Обе ветки используют исходный escaped URI без повторного decode. Public branch
проверяет prefix/segment match, восстанавливает `X-Forwarded-Prefix` из authority
и удаляет `X-Tunnel-*`. В SDK Client возвращённый tuple дополнительно сравнивается
с точной регистрацией этой QUIC-сессии. Lease, certificate expiry и parent context
ограничивают handler и native I/O; callbacks/body cleanup сохраняют ownership до
actual return. Закройте transport и дождитесь `Shutdown` перед закрытием stores.

Real reverse HTTP/3 tests покрывают обе ветки одного handler, HMAC/replay,
частичный envelope без fallback, policy deny, invalid/expired public leases и
foreign registration tuple. Их тестовые authority callbacks и RAM replay не
являются приёмкой production providers или полного CLI deployment.

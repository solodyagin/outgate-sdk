# Проверка подписанной доставки

`delivery` объединяет production `httpsig` и `delegation` на исходных публичных metadata запроса. Поддерживаются оба leg: outgatecall на service listener gateway и outgategateway на стороне получателя. `Verifier` работает с метаданными. Для подписанных запросов к получателю `NewHandler` соединяет проверку с HTTP-обработчиком и replay store.

`New(Config)` фиксирует leg, копирует logical attribute → header mapping и принимает общий thread-safe JWT verifier. Указанные headers проходят тот же allowlist, что `httpsig`; имена нормализуются в lower-case, aliases/reserved names запрещены. JWT может отсутствовать только для background-only verifier: user delivery в таком случае отклоняется. Development fallback отсутствует.

`Verify(request, key, expectedBinding, now)` сначала выполняет bounded profile/HMAC/time verification, затем проверяет ожидаемые caller, target и deployment grant ID. `Key` должен быть заранее выбран по доверенному leg/caller configuration после transport identity/grant checks. Expected binding берётся из аутентифицированного состояния, а не из самих HTTP headers.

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

Подготовительный `NewSecurityRenewal(RenewalOptions{...})` создаёт общий
ограниченный пул владельцев будущего продления: `MaxActive` обязателен и лежит
в пределах 1…1000000; `Interval` и `Timeout` по умолчанию равны 1s и могут быть
только уменьшены. Пул не запускает фоновых задач; `Active()` возвращает число
занятых reservations. Пока он не подключён к `HandlerConfig`, создание пула
не меняет срок обработки запросов. Внутренний controller выполняет один sequential checker и независимо отменяет
exchange при timeout/expiry; закрытие ждёт фактического возврата checker.
Нулевой/истёкший lease, срок далее 5s или за пределами hard bound отклоняются;
поздний результат не оживляет exchange. Controller пока не подключён к handler.
Подключение controller к handler остаётся следующим шагом;
пятисекундный предел сохранён.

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
connection; HTTP/2/HTTP/3 adapter должен ограничивать affected stream.
Режим по умолчанию выключен для совместимости с custom writers. Это ещё не
renewal: текущий incoming lease≤5s сохранён. Реальные upload cancellation checks
выполнены для native HTTP/1 и HTTP/2; HTTP/3 и long signed SSE проверяются отдельно.

`delivery.NewHandler` принимает `HandlerConfig` и прикладной `http.Handler`. В SDK Client укажите эту конфигурацию через `client.Config.IncomingDelivery`. Client сверяет target, instance, version и mount с текущей регистрацией QUIC и использует её режим preserve/strip.

- `Prepare` получает TLS 1.3 с проверенной цепочкой peer и bounded метаданные исходного запроса. Callback применяет rate limits, проверяет peer/grant/session и выбирает ключ и ожидаемую привязку из доверенного состояния. HTTP-поля на этом шаге служат только подсказками.
- После проверки HMAC и, при наличии пользователя, issuer JWT, `Authorize` проверяет актуальный маршрут, revision, права делегирования и состояние отзывов. Callback возвращает срок действия решения. До реализации продления срок ограничен пятью секундами с начала transport admission и временем истечения JWT. Активный handler получает отменяемый context и должен реагировать на его завершение.
- `ReplayStore.Reserve` должен вернуть успех только после устойчивого commit. Повтор и ошибка подписи дают `401`, запрет политики — `403`, исчерпание caller quota — `429`, недоступность или исчерпание общего replay state — `503` с `Retry-After: 1`.
- После commit `FromContext` предоставляет проверенный контекст и mount. В Client доступны `UserContextFromContext`, `CallerServiceFromContext` и `MountInfoFromContext`. Strip сохраняет исходный query и escaped локальный путь. Прикладной обработчик получает исходные streaming bytes через ownership-обёртку; исходный request/body pointer не заменяется. Служебные Outgate/signature/tunnel headers удаляются перед вызовом обработчика.

Этот вход обслуживает подписанные запросы. [`replay.SQLite`](../replay/README.md) подходит для `ReplayStore` после подготовки verifier namespace и recovery. Gateway service listener, PostgreSQL, актуализация отзывов и продление lease остаются отдельной работой. Вызовы из browser listener, WSS, WebSocket и `BindUserSession` требуют отдельных адаптеров.

Тесты используют actual HMAC/RS256 signatures для обоих legs: background/user, Unicode roles, semantically forged signed claims/headers, binding/strip/mount mismatch, exact attribute representation, config/result ownership и отдельный replay reserve. `FuzzDeliveryUserEquality` проверяет, что корректный HMAC не позволяет изменить user claims.

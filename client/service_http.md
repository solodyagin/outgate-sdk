# Фоновые межсервисные HTTPS-вызовы

`Config.ServiceHTTP` вместе с `Config.QUIC` включает обычные background-вызовы по ТЗ 3.14/3.21/3.25 и профилю protocol §9. Это отдельный HTTPS listener gateway, не HTTP внутри исходящего QUIC tunnel. Production включён по умолчанию; SDK использует certificate и публичный grant ID из принятой gateway пары. Opaque grant secret в HTTPS headers не передаётся. HMAC signing key задаётся отдельно от TLS private key/grant и копируется при New.

```go
c, err := client.New(client.Config{
    QUIC: tunnelConfig,
    Handler: authorizedHandler,
    ServiceHTTP: &client.ServiceHTTPConfig{
        ServerRoots: serviceListenerCAs,
        SigningKey: client.HMACKey{ID: signingKeyID, Secret: signingSecret},
    },
})
// Обработайте err. Run и внешне проверенный security gate настраиваются
// по client lifecycle; default SecurityReady=false не меняется.
serviceHTTP, err := c.ServiceHTTPClient("https://gateway.example.com:9443")
ctx := client.WithTargetService(requestContext, "reports-service")
req, err := http.NewRequestWithContext(ctx, "POST",
    "https://gateway.example.com:9443/api/reports?format=csv", streamingBody)
resp, err := serviceHTTP.Do(req)
// Обработайте err; успешный resp.Body нужно прочитать/закрыть.
```

Переменные в примере принадлежат приложению; это API sketch, не production bootstrap. New и ServiceHTTPClient не вызывают source, не открывают sockets и не запускают workers. Конструктор проверяет и копирует явные CA/signing key. ServerRoots задаёт trust HTTPS listener отдельно от QUIC ServerRoots/ClientRoots. HTTPS origin не содержит userinfo/query/fragment/прикладного пути; завершающий `/` допустим. Каждый request обязан использовать тот же origin и context с WithTargetService. Host override, меняющий origin, отклоняется. Отсутствие настройки/ключа, неверный target/URI/framing или supplied trusted headers дают локальный отказ до сети. Custom Config.Connect без builtin Config.QUIC пока не поддерживает этот API.

Каждый вызов проходит актуальный Ready gate. До готовности возвращается client_not_ready, после final Close/revoke — client_closed. Вызов клонирует request/headers, формирует caller/target, background manifest `[]`, production hop-limit `8` и публичный grant ID, затем подписывает exact escaped path/query профилем outgatecall. Caller, TLS certificate и grant ID берутся из одного accepted поколения. Явный `X-Outgate-Expected-Route-Revision` допускается только при валидном single-valued decimal значении и всегда покрывается подписью; discovery/cache helper описан в [discovery.md](discovery.md). Lower-case names и повторения application headers сохраняются в canonical Header representation. Authorization/Cookie передаются только если приложение явно включило их в данный Request; из других context/запросов они не извлекаются. Body заранее не читается и не буферизуется. TLS 1.3, hostname verification, mTLS в production, явные roots, без ambient proxy/system trust fallback.

Для гарантии отсутствия прозрачных business retries этот первый transport использует только HTTP/1.1 с новым connection на каждый request, DisableKeepAlives и отключённым GetBody у wire-копии. Встроенный HTTP/2 и повторное использование соединений выключены явно; автоматического выбора другого транспорта нет. Go Transport не повторяет ошибки нового HTTP/1.1 connection, включая GET и запросы с Idempotency-Key. Redirect отключён через http.ErrUseLastResponse; исходный ответ возвращается приложению. Прикладные статусы/тела, включая 409, не переупаковываются и не повторяются. Keep-alive pool с отдельной гарантией no-replay остаётся будущей оптимизацией.

Параллелизм ограничен MaxConcurrent (default 100, максимум 1000) на Client, включая незавершённые response bodies. Превышение даёт quota_exceeded локально. Dial/TLS defaults/max — по 5s, response headers и body idle defaults/max — по 60s; положительные меньшие значения допустимы. URI ограничен 8192 bytes, headers/выходная подпись — 32 KiB с bounded field count, response header limit — 32 KiB. Для background calls total timeout не навязывается: действует minimum caller/security/shutdown deadline. Пользовательский вызов дополнительно ограничен JWT expiry и user-security lease не более 30s. Idle upload timer начинает отсчёт при первом чтении producer, response idle timer — с headers; успешные body reads продвигают соответствующий таймер. Нулевые reads не продлевают idle. Body должен соблюдать стандартный net/http контракт: Close разблокирует конкурентный Read.

Новая HTTPS доставка использует только текущие credentials после новой readiness. При ротации новый TLS certificate/grant ID применяется к новым connections, старый accepted HTTPS stream может продолжаться до своего captured old security/credential deadline. Revoke отменяет все поколения немедленно; сокращение security deadline и final Close ограничивают активные вызовы. Close запрещает новые calls, ждёт accepted responses в пределах общего earliest shutdown deadline и затем отменяет оставшиеся; Done/Run ждут освобождения SDK call slots. После transport failure/local rejection request body закрывается без чтения для повтора. EOF/Close/cancellation освобождают quota; пустой response body освобождает её сразу.

Error.Error() RoundTripper содержит только безопасный code, typed Error доступен через errors.As; errors.Is сохраняет cancellation/deadline cause. Стандартный http.Client.Do дополнительно оборачивает ошибки в url.Error с исходным URL: публичные diagnostics должны использовать code, а не печатать полный URL/Unwrap с query/peer text. Body Read/Close сохраняет обычные streaming I/O errors. Это не проверка HMAC на стороне gateway, replay reservation или route policy; production listener и durable security backend ещё не реализованы.

Поддерживаются обычные фоновые и [пользовательские calls](user.md) с ограниченным RS256 issuer JWT профилем. JWKS loader, входящий user middleware, inherited hop context и WebSocket Upgrade/Hijacker остаются в работе. NewServiceRequest/discovery/cache invalidation реализованы отдельно. User/Outgate/Tunnel headers, supplied signatures и Upgrade отклоняются; локальный user context не превращается в подтверждённые claims. Request trailers и явный TransferEncoding пока не принимаются. Этот шаг не завершает весь контракт прикладного SDK.

Проверки используют отдельные actual mTLS HTTPS и QUIC listeners с synthetic admission: проверка HMAC по actual wire URI, immutable headers/key snapshots, streaming upload/response, TLS rejection, readiness/origin/header guards, отсутствие redirects/replay GET/POST, quota/cancellation/idle/Close/revoke/security deadline и смена certificate/grant поколения при сохранении старого accepted stream. Это client integration tests, не production gateway admission/replay acceptance.

## Отзывы исходящих credentials

Для production mTLS явно задайте `ServiceHTTPConfig.CheckCredential` равным
`store.CheckCredentialFreshness` из [CredentialSQLite](../revocation/credential-sqlite.md).
Владелец приложения поддерживает актуальный источник до завершения клиента.
Фильтр должен охватывать собственный service и разрешённых получателей.
Без callback прежний API не проверяет локальный список отзывов. В development
задание callback отклоняется.

До сети и при продлении SDK проверяет SHA-256 SPKI и serial принятого клиентского
сертификата, публичный grant ID, отзыв целевого service и для подписанных
запросов ID ключа HMAC отправителя. Discovery GET не использует HMAC.
Каждая проверка в SQLite учитывает также отзыв всего service владельца.
Неизвестный владелец, ошибка или срок вне интервала (now, now+5s] закрывают вызов.
Смена поколения не подменяет credentials активного потока.

Проверки идут последовательно с интервалом до 1s и бюджетом до 2s на раунд.
Продление ограничено исходным сроком certificate/grant, security deadline
и контекстом вызова. Отмена транспорта не ждёт зависшего callback. До его
фактического возврата сохраняются квота вызова и ожидание завершения клиента.
Проверка отзывов дополняет Ready, проверку TLS и политику шлюза. Она не определяет
владельца TLS-сертификата шлюза по URL и не подтверждает актуальность grant,
политики или ключа подписи.

### Сертификат шлюза

Для проверки шлюза укажите вместе с `CheckCredential` доверенную привязку
`GatewayCredential: &client.GatewayCredentialBinding{Origin: "https://gateway.example.com:9443", Owner: "gateway-service"}`.
Owner задаёт deployment, он должен присутствовать в фильтре SQLite.
SDK копирует привязку при создании и разрешает только этот HTTPS origin
для вызовов и discovery. Без привязки проверка отзывов шлюза выключена.

После штатной проверки имени и цепочки TLS, до HTTP-записи, SDK проверяет
SPKI и serial серверного leaf для указанного владельца. Продление ограничено
самым ранним NotAfter в первой проверенной цепочке. Отзыв владельца в SQLite
также закрывает поток. Проверки отправителя и шлюза могут идти параллельно,
по одному последовательному циклу на каждую сторону. Квота освобождается после
завершения обеих проверок, включая отмену во время TLS handshake.

[Периодическая проверка безопасности](quic.md) продлевает только отдельный
срок актуальности сессии. Обновление снимка отзывов само по себе не заменяет
эту проверку. Срок из SetSecurity можно только сократить.

### Актуальный допуск к вызову

В production `ServiceHTTPConfig.CheckAuthority` подключает одну проверку
актуального допуска вместе с `CheckCredential` и `GatewayCredential`.
Провайдер проверяет grant, роль и поколение регистрации, политику для метода
и пути и активный HMAC-ключ по одному согласованному представлению доверенных
данных. ID ключа должен однозначно определять его поколение. Для discovery
провайдер проверяет отдельное разрешение чтения и получает пустой `SigningKeyID`.
Попадание в кеш discovery исключает сетевой GET. Последующий подписанный
запрос всё равно проходит собственную проверку.

`ServiceHTTPAuthorityQuery` содержит service/instance/version, поколение
принятых credentials, SPKI/serial, публичный grant ID, получателя, HTTPS
origin и настроенного владельца слушателя. Путь декодирован один раз и
передаётся без query string. `Delegated` указывает, что SDK проверил
пользовательское утверждение. JWT, HMAC secret и TLS private key провайдеру
не передаются. Проверка делегирования и проверка на шлюзе продолжают действовать.

Верните абсолютные `FreshUntil` в интервале `(now, now+5s]` и `HardUntil`
позднее текущего времени. SDK берёт минимальный срок источников и сохраняет
самую раннюю жёсткую границу, полученную за время вызова. Провайдер должен
соблюдать context и поддерживать конкурентные вызовы. Timeout, panic,
ошибка и неверный срок отклоняют отправку или закрывают текущий поток.
При остановке SDK удерживает квоту до фактического завершения проверки.

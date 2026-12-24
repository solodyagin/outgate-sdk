# Reverse HTTP/3

`quichttp` подключает обычный HTTP к уже зарегистрированному `quiccontrol.Carrier`. `NewGateway` создаёт single-session `http.RoundTripper`, `NewService` — reverse HTTP/3 server с `Serve`/`Close`. Направление сверяется с ролью carrier, а право подключить HTTP/3 выдаётся один раз через `ClaimHTTP3`. Listener/dialer, маршрутизация, readiness, авторизация и прикладной `client` находятся вне этого пакета. Успешный ack не разрешает автоматически направлять запросы.

Gateway принимает request с абсолютным HTTPS URL, сохраняет прикладной Host и исходные escaped path/query. Входящие `x-tunnel-request-id` удаляются без учёта регистра; перед отправкой назначается новый монотонный positive u64. Service проверяет единственность/канонический формат и отсутствие reuse, удаляет ID до verifier/handler. Signed/user headers не создаются этим пакетом: переданный Handler должен включать настоящую authorization/signature middleware. Публичный request ID не является identity.

Существующие metadata helpers `protocol/v1` проверяют HTTP fields с учётом согласованных URI/header/inflight limits. Размер expanded HTTP/3 field section включает pseudo headers, transport ID и 32 bytes overhead на field. Header names и повторяемые значения сохраняют HTTP-семантику и порядок значений. Gzip negotiation/decompression отключены. `net/http` URL у принимающего handler остаётся origin-form. Request trailers отклоняются.

Пакет использует напрямую `http3.ClientConn.RoundTrip`, не `http3.Transport.RoundTrip`: автоматического dial/retry/переназначения нет. Redirect возвращается вызывающему слою без перехода. `GetBody` и `Idempotency-Key` не разрешают повтор после reset или GOAWAY. Вызывающий код также не должен повторять уже начатый business request и не должен включать автоматические redirects/retries поверх adapter.

Request/response bodies потоковые; полная буферизация отсутствует. Request context отменяет QUIC stream и закрывает upload reader. Gateway slot удерживается до окончания обоих направлений; ранний response EOF не освобождает продолжающийся upload. `Response.Body.Close` отменяет остаток exchange. Для body действует контракт net/http: concurrent Close должен разблокировать Read. Handler slots ограничены отдельно на service, в том числе против peer, обходящего gateway admission. Запрос сверх лимита возвращает 503 без вызова handler; автоматического retry нет.

`RoundTripWithCompletion(req, completed)` предоставляет внешнему lifecycle точное событие окончания обоих направлений, в том числе при раннем response EOF, отмене и pre-I/O отказе. Callback вызывается ровно один раз, может выполниться до возврата RoundTrip либо асинхронно, работает вне внутренних mutex и должен быстро возвращаться. Обычный RoundTrip сохраняет прежнее поведение. Native session lease освобождают в completed, а не сразу после получения response headers/EOF.

Session-long request IDs хранятся в отсортированных непересекающихся диапазонах: последовательные и reordered contiguous IDs сливаются, завершённые IDs не переиспользуются. Число диапазонов фиксировано при старте и ограничено `min(max_inflight+1, buffer_bytes/64)`, минимум 1. Чрезмерно разреженные IDs исчерпывают этот ledger и закрывают session с quota_exceeded. Это явный bounded resource limit; контролируемое graceful reconnect до исчерпания предстоит реализовать в Client. Native QUIC/HTTP3 buffers, middleware и handlers требуют отдельного общего transport budget; предел ledger не заменяет его измерение.

Для negotiated minor-1 capability `quic_quiescent_fence` gateway `Pause()` навсегда останавливает выдачу IDs и возвращает frozen logical request-ID watermark. Lifecycle ждёт completion обоих направлений всех ранее принятых exchanges перед передачей fence на stream 0. `Service.Quiesce(ctx, watermark)` вызывается только после проверки capability/direction/command ledger: закрывает handler admission и ждёт actual handler cleanup. Поздний ранее не использованный ID ≤ watermark reset-ится H3_REQUEST_CANCELLED без verifier/handler и без закрытия connection; duplicate/invalid/более высокий ID остаётся protocol error. `Fence(watermark)` закрывает admission без ожидания, `Active()` сообщает число actual handlers; control driver может продолжать принимать встречные команды. Повторный fence не может увеличиваться; timeout Quiesce не открывает admission обратно. Владелец lifecycle ограничивает полный drain deadline и закрывает carrier при истечении.

Stream reset изолирован от других запросов. Потеря carrier/connection закрывает все операции. `transport/quicsession` интегрирует service-side sessionstate fences/readiness/expiry и actual cleanup. Route selection и durable registration находятся вне SDK.

## Внутренний CONNECT для WebSocket

Gateway вызывает `RoundTripWebSocketWithCompletion` после допуска маршрута. SDK выделяет ID и слот из того же пула, что и для обычного HTTP. CONNECT адресован только `outgate-app-channel.invalid:443`. Внутренний HTTP/3 статус 200 открывает канал, по которому передаётся HTTP/1.1 handshake приложения. SDK проверяет ответ 101, ключ подтверждения и согласованный subprotocol. Отказ приложения возвращается со своим статусом и потоковым телом.

На стороне сервиса виртуальный `net.Conn` поверх QUIC stream обслуживает один запрос в `net/http.Server`. Обработчик получает `http.Hijacker` и TLS-состояние зарегистрированного peer. При ответе 101 тело ответа реализует `io.ReadWriteCloser` и `CloseWrite`. FIN закрывает одно направление. Отмена или отзыв защищённой сессии сбрасывает её stream. Сервис учитывает открытое соединение в drain после возврата прикладного обработчика. Публичный listener шлюза подключается к этому API отдельно.

Из корня SDK:

```bash
GOWORK=off go test -race ./...
GOWORK=off go vet ./...
GOWORK=off go test ./transport/quichttp -count=30
python3 -B tests/verify_sbom.py
```

Loopback tests используют verified mTLS и реальные HTTP/3 streams: SSE до EOF upload, carrier progress, exact Host/escaped URI/repeated fields, half-close, context cancellation, bounded admission с двух сторон, duplicate/malformed IDs, concurrent requests, reset без повторов GET/HEAD/OPTIONS/POST и отсутствие redirect follow. Authorization callback в этих тестах синтетический.

`Service.Close` немедленно запрещает новое handler admission и закрывает
transport и ждёт HTTP/3 cleanup, включая активные handlers. Для закрытия borrowed stores используйте
`Service.Shutdown(ctx)`: он также закрывает transport и ждёт фактического возврата
всех уже допущенных handlers. Отмена ожидания не освобождает owners; повтор с
новым context разрешён. Закрытый carrier сам по себе не доказывает cleanup.
На Service запускается не более одной cleanup-задачи даже при concurrent/repeated
Shutdown. Для WebSocket ожидание охватывает прикладной обработчик и принадлежащий ему виртуальный канал.

`Service` использует публичный quic-go `RawServerConn` для HTTP/3 parsing/framing,
собственный accept loop и writer capability `AbortStream()`. Она reset-ит оба
направления только текущего QUIC stream (`H3_REQUEST_CANCELLED`) без ожидания
handler/checker/body cleanup и без hijack. `delivery.NativeExpiry` использует её
для signed security expiry/renewal; без capability HTTP/3 отклоняется до replay.
Lookup native stream существует только до actual завершения HTTP/3 handler.
Close/Shutdown join-ят accept loops, HTTP/3 handlers и unidirectional workers;
истечение ожидания не освобождает borrowed state. Это не включает trusted
production authority binder, replay recovery barrier или end-to-end gateway
приёмку обеих signing legs.

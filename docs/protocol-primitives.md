# Wire primitives и границы проверки

Этот справочник описывает низкоуровневый пакет `protocol/v1`. Для подключения сервиса начните с [README SDK](../README.md).

`protocol/v1` предоставляет:

- `U64`: JSON decimal string с проверкой канонической записи и overflow.
- QUIC bootstrap `Outgate1` и length-prefixed control frames с ограничениями до выделения буфера.
- Encode/decode WSS binary chunks с 16-byte header и непрозрачным payload.
- `ValidateControlJSON`: ограниченный JSON object, UTF-8, глубина, duplicate keys, surrogate pairs.
- `DecodeRegister`: обязательные/неизвестные/null поля, wire- и семантические ограничения регистрации.
- Строгие `DecodeRegisterAck`/`DecodeRegisterNack`, semantic validation и сверку ack с исходным register.
- Строгие `DecodeRequestStart`/`DecodeResponseStart`: ordered headers, HTTP tokens, escaped URI, Host, Content-Length и запрет ordinary hop-by-hop полей.
- Строгие `DecodeRequestEnd`/`DecodeResponseEnd`, `DecodeWindowUpdate`, `DecodeCancel`/`DecodeCancelAck`: поля EOF, credit и отмены без проверки stream state.
- Строгие `DecodeWebSocketOpen`/`DecodeWebSocketOpenAck`/`DecodeWebSocketEnd`: metadata с сохранением handshake headers, initial credit и directional EOF без channel state.
- Строгие `DecodeInstanceStatus`, `DecodeDrain`/`DecodeDrainAck`, `DecodeUnregister`/`DecodeUnregisterAck`, `DecodeReconnect`: readiness fields, command IDs/deadlines и acknowledgement без session state.
- Negotiation capabilities, нормализацию registration prefixes, однократное декодирование route path и segment matching.

`ReadControl`/`WriteControl` проверяют только framing и общий JSON, а не schema всех сообщений. Все 19 control messages имеют типизированные codecs и Validate: register/ack/nack; request/response start/end; window_update; cancel/ack; websocket_open/open_ack/end; instance_status; drain/ack; unregister/ack; reconnect. Вызывающий слой выбирает codec по type и отвечает за направления, session state, лимиты памяти/credit, mTLS/grants/permissions и deadlines. Stream codecs не проверяют накопление/overflow credit, резервирование budget, соответствие bytes_sent chunks/Content-Length, монотонность cancel IDs, соответствие ack ledger или порядок EOF/cancel. Чтение credentials не является аутентификацией.

`DecodeChunk` возвращает payload, ссылающийся на исходный message buffer. WSS adapter обязан ограничить assembled message до allocation и не переиспользовать buffer до consumption. Wire-лимит chunk не заменяет выданный receiver credit.

Пакеты `protocol/v1`, `wssstate`, `sessionstate` и `httpsig` не открывают sockets и не содержат SQL, registry, RBAC или gateway dependencies.

Session codecs проверяют положительные u64 sequence/command_id, observed_at 0…253402300799, boolean ready, закрытый status code enum, deadline_ms 1…30000 и формат command code. Они не проверяют рост sequence, freshness/security readiness, уникальность command_id, соответствие ack, starts fence или действующий deadline; для этого нужна session state machine. Команды не выполняют I/O и не запускают reconnect.

# Fixed HTTPS JWKS source

`NewJWKSLoader(JWKSConfig)` создаёт независимый issuer-key provider без I/O,
workers или запроса token metadata. Он нужен перед созданием delegation verifier
и при явной замене его KeySnapshot. Один экземпляр loader используется совместно
всеми refresh triggers настроенного источника, включая unknown-kid обработку.
Создание нового loader на каждый запрос обходит общий budget и не является
поддерживаемой runtime integration.

## Trust и refresh

`JWKSConfig.URL` — заранее настроенный HTTPS URL без userinfo/query/fragment,
с точным DNS/IP authority и optional port1…65535. Encoded paths не поддерживаются.
Токен не выбирает URL, CA, algorithm или key type. Roots обязательны, копируются;
system trust, environment proxy, redirects, cookies, credentials и TLS fallback
отсутствуют. Native transport использует TLS1.3, deadline≤2s (default2s), bounded
response headers16KiB и один connection slot. HTTP compression отключена.

`Load(ctx)` синхронно получает whole owned `KeySnapshot`. Один nonblocking owner
сохраняется до actual HTTP Read/Close/parser completion. Первая попытка доступна
сразу, следующие — не чаще одной за30s; budget расходуется и при неуспехе/отмене
допущенной попытки. Concurrent calls не ставятся в очередь, возвращают
`ErrJWKSRateLimited`. Уже отменённый parent не начинает попытку. Automatic retry,
periodic workers, discovery, conditional GET/304 и auto unknown-kid fetch отсутствуют.
Приложение вызывает Load по своему контролируемому refresh schedule/trigger.

После успешного Load передайте snapshot в `delegation.New(Config.Keys)` либо
`Verifier.ReplaceKeys`. Связь exact issuer→configured URL задаёт trusted composition,
а не токен; KeySnapshot сам не содержит issuer binding. Замену всех ключей verifier
выполняет атомарно с собственными копиями. Не устанавливайте partial/error result.
Unknown kid до пригодной замены остаётся отказом. Refresh error не удаляет и не
продлевает прежде установленный usable cache; verifier самостоятельно закрывает
проверки при его original ValidUntil. Немедленное удаление ключа требует также
актуального issuer-key revocation provider, который этот loader не заменяет.

TTL по умолчанию5min, допускается только уменьшение. LoadedAt — начало fetch,
не окончание body read. ValidUntil дополнительно capped earliest certificate
expiry всей verified TLS chain. Cache-Control не продлевает configured bound.
Final fence проверяет parent/request cancellation, absolute deadline, shutdown и
snapshot expiry после actual body Close/parse; задержка context timer не даёт allow.

## Bounded RS256 profile

Принимается только HTTP200 с единственным Content-Type application/json либо
application/jwk-set+json без parameters. Compressed/trailer/error/redirect responses
отклоняются; body≤65536 bytes при known и chunked length, bound до JSON parsing.
JSON validator проверяет UTF-8/surrogates, duplicates на всех уровнях и depth.

JWKS содержит keys array из1…32 RSA public keys с unique kid. Обязательны kty=RSA,
kid, n, e; alg optional, при наличии только RS256; use optional, только sig;
key_ops optional, только singleton verify. Каждая RSA2048…8192 bits, odd modulus,
odd exponent3…2147483647; base64urlUInt canonical/minimal/unpadded. Любой invalid
или unsupported key делает весь snapshot непригодным; partial selection отсутствует.
Private RSA parameters d/p/q/dp/dq/qi/oth запрещены даже как null.

Это ограниченный RS256 subset [RFC7517](https://www.rfc-editor.org/rfc/rfc7517.html)
и RSA public parameters [RFC7518 §6.3.1](https://www.rfc-editor.org/rfc/rfc7518.html#section-6.3.1).
Other bounded metadata игнорируются: x5u/x5c/jku не создают I/O и не меняют n/e
или trust. Смешанные RSA/EC/encryption keysets требуют отдельного явного профиля.
Loader не проверяет assertion claims, issuer/session/token revocations, service
grants, routes, HMAC keys, admission rate или replay state.

## Shutdown и verification

`Shutdown(ctx)` запрещает новые Load, отменяет native I/O и ждёт actual cleanup.
Без caller deadline использует30s. Timeout сохраняет owner до фактического
возврата Read/Close; повтор Shutdown после cleanup допустим. Late successful
response не публикуется после shutdown. Previously installed verifier snapshots
имеют собственный lifetime; source shutdown не равен отзыву issuer keys.

Errors содержат только safe enums без URLs/body/parser details. Parent context
cancellation/deadline остаются проверяемыми через errors.Is; internal fetch failures
дают ErrJWKSUnavailable. Unit/native HTTPS tests покрывают загрузку с проверкой
подписанного JWT, explicit rotation, valid-cache retention/no lease extension,
TLS trust/hostname, redirects, size/header/media/compression/trailers, concurrency,
shutdown ownership и absolute deadline при delayed context timer. Parser fuzz:
`go test ./delegation -run '^$' -fuzz FuzzJWKS -fuzztime=15s`.

Чтобы использовать этот API в template/gateway, явно обновите их SDK pin после
публикации соответствующего revision и проверьте integration заново.
Полные deployment config, background refresh wiring, issuer revocations и real
signed tunnel acceptance остаются следующей межкомпонентной работой.

[Issuer runtime](issuer.md) предоставляет managed issuer binding и periodic/
unknown-kid integration поверх этого low-level source без дублирования budget.

# Issuer-bound JWKS runtime

`NewIssuer(IssuerConfig)` связывает один exact configured issuer и owned claim map
с одним shared [JWKSLoader](jwks.md). Конструктор не выполняет I/O и не запускает
workers. Он не принимает initial keys: до успешного explicit Refresh либо initial
Run ключи отсутствуют, Health/verification закрыты. Оператор создаёт ровно один
Issuer на configured issuer/source и разделяет его между всеми потребителями;
создание отдельного runtime на каждый запрос обходит общий refresh budget.

## Встраивание

`IssuerConfig` содержит Issuer, Claims, ClockSkew, JWKS (URL, explicit CA roots,
TTL, Timeout) и Interval. Issuer/claim profile валидируется так же, как delegation.New,
с owned копией attributes. URL/CA никогда не берутся из token iss/jku/x5u. Связь
issuer→URL задаётся trusted composition; разные issuer требуют отдельных явно
настроенных runtime, без lookup/discovery по недоверенному токену.

Interval default1min, разрешено30s…2min, строго меньше configured TTL(default5min).
JWKS timeout≤2s, TTL≤5min и общий source gate≥30s остаются ограничениями loader.
Очень короткий TTL≤30s не подходит этому managed scheduler и отклоняется.

`Verifier()` возвращает borrowed `*delegation.Verifier` для существующих SDK/
gateway API. Local Verifier.Verify по-прежнему не выполняет I/O. Public ReplaceKeys
для managed verifier запрещён: источником ключей остаётся этот Issuer. Static
`delegation.New(Config)` и его explicit ReplaceKeys сохраняют прежнее поведение.

При старте composition может вызвать `Refresh(ctx)`, проверить ошибку и лишь затем
запустить `Run(ctx)`; либо сразу Run, который сначала синхронно загрузит ключи.
Начальная ошибка Run терминальна для этого owner, с shutdown/fenced verifier.
Readiness проверяет `Health(ctx)`, возвращающий оригинальный ValidUntil пригодного
snapshot. Health ничего не продлевает и не означает свежесть policy/revocations.
После initial success Run вызывает periodic Refresh последовательно, без worker
replacement. Periodic error/rate limiting не продлевает и не очищает ещё пригодный
cache; когда original expiry наступает, Verify/Health отказывают до успешной
trusted scheduled/manual загрузки. Умышленное удаление ключа требует также
issuer-key revocation checks; JWKS cache не заменяет канал отзывов.

## Unknown kid

`Issuer.Verify(ctx, token, caller, target)` явно включает controlled on-demand
refresh. Сначала выполняется полная local verification. Для malformed token,
foreign issuer, неверных alg/typ, crit/b64, audience/actor mismatch, known kid либо
initial/unusable snapshot сетевой запрос не начинается. Для syntactically valid
unknown kid при пригодном initial snapshot используется тот же shared Refresh.
Loader допускает не более одной попытки за30s суммарно для scheduled/manual/
unknown triggers; concurrent triggers не ставятся в очередь и получают rate limit.

После успешной загрузки JWT снова проходит все signature/profile/claim проверки
на текущих ключах. Refresh не является разрешением на dispatch, не резервирует
nonce и не повторяет business request. Token metadata не меняет configured source.
Полные claim/time/revocation/route checks по-прежнему обязательны; дешёвый unknown
prefilter сам не подтверждает identity. Existing APIs с *Verifier используют local
path. Для signed incoming delivery явный adapter — `delivery.Config.Issuer` и
`delivery.Verifier.VerifyContext`: HMAC/expected binding предшествуют issuer I/O,
после него вся доставка повторно проверяется локально. Recipient handler использует
свой bounded admission context; обычный `Verify` остаётся без I/O.

## Lifetime и shutdown

Run вызывается один раз. Отмена Run через один tracked context notification
закрывает managed keys и отменяет source до ожидания actual Body.Close; notification
не создаёт replacement fetch. Выход Run join-ит notification и actual refresh cleanup. `Shutdown(ctx)` сразу закрывает managed verifier для последующих checks,
отменяет loader I/O и ждёт actual Read/Close/publication owner. Timeout не освобождает
живую ownership; повтор Shutdown после cleanup допустим. При отсутствии caller
deadline используется30s. Loop замечает stop и возвращается независимо; join Run
перед освобождением зависимостей composition. Новые Refresh/Run после shutdown
отклоняются, поздний network success не устанавливает ключи.

Publication повторно проверяет request absolute deadline/expiry под verifier lock,
поэтому contention между fetch и replacement не создаёт late allow. Borrowed
Verifier не предоставляет cancellation уже идущей RSA операции; per-request
runtime authorization/leases остаются независимыми обязательными fences.

Тесты используют real HTTPS source и signed assertions для initial binding,
controlled unknown-kid rotation, retained cache/original expiry, managed key override
rejection, shared concurrency и current audience/actor/profile checks. Scheduler
unit tests явно сокращают private interval/gate через test-only seam; production
constructor/loader bounds сохраняются. Blocked Body.Close и publication contention
регрессии проверяют retained ownership и absolute deadline. Native production
issuer/grant/policy/revocation wiring и signed tunnel acceptance ими не заменяются.

Для внедрения в gateway/template обновите consumer pins на SDK revision,
содержащий этот API, и проверьте composition integration. Production CLI этим runtime не открывается.

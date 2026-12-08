# Outgate SDK для Go

Go-библиотека для подключения HTTP-сервисов к [Outgate](https://github.com/solodyagin/outgate). Сервис сам устанавливает исходящее QUIC-соединение с gateway, а gateway передаёт через него запросы вашему `http.Handler` по HTTP/3. Для этого обработчика не нужно поднимать отдельный входящий HTTP listener.

```text
HTTP-запрос → Outgate gateway → QUIC / HTTP/3 tunnel → ваш http.Handler
                                ↑
                     соединение открывает сервис
```

SDK управляет соединением, регистрацией, readiness, переподключением и graceful shutdown. Для исходящих межсервисных запросов есть отдельный подписывающий HTTPS-клиент.

**SDK ещё развивается.** Обычный потоковый HTTP/3, lifecycle клиента, credentials, подписанные межсервисные вызовы и discovery реализованы. Готового запуска без настройки gateway и security policy пока нет; WSS transport и WebSocket/Upgrade/Hijacker ещё не реализованы. Наличие API не означает завершённую production-приёмку.

## Установка

Нужен **Go 1.27.4 или новее** (версия модуля указана в [go.mod](go.mod)). Из каталога вашего Go-проекта:

```bash
go get github.com/solodyagin/outgate-sdk/client
```

Для воспроизводимой сборки закрепите проверенную ревизию, например через `go get github.com/solodyagin/outgate-sdk@<commit>` с настоящим hash коммита. Версионированный release пока не выпущен. Исходники gateway, локальный `replace` и `go.work` для использования SDK не нужны.

## Что подготовить для подключения

Параметры выдаёт или согласует администратор вашего Outgate deployment:

| Что | Где используется |
|---|---|
| QUIC-адрес gateway (`host:port`) и TLS server name | `QUICConfig.Address`, `ServerName`; до gateway должен проходить UDP |
| CA gateway и CA identity сервиса, trust domain | `ServerRoots`, `ClientRoots`, `TrustDomain` |
| Service ID, instance ID, версия, пути и остальные параметры регистрации | `QUICConfig.Register`; должны соответствовать выданным правам |
| Клиентский certificate/private key, deployment grant и поколение credentials | `QUICConfig.Credentials`; SDK не выдаёт grant самостоятельно |
| Проверка входящих подписей, прав и replay | `Config.IncomingDelivery` либо собственный security middleware |
| Проверенное состояние security и его срок действия | `QUICConfig.Session` и последующие обновления через `Client.SetSecurity` |

Production включён по умолчанию: TLS 1.3, проверка сертификатов и mTLS обязательны. Автоматического перехода на development, другой транспорт или ослабленную TLS-проверку нет.

Для файловых credentials используйте `client.FileCredentials(root, manifest)`. Формат manifest, атомарное обновление пары и варианты static/callback source описаны в [руководстве по подключению QUIC](client/quic.md). Не помещайте grant, private key и HMAC-ключи в исходники или логи.

## Подключение обработчика и lifecycle

Ниже — функция интеграции, а не самостоятельная программа. Приложение передаёт подготовленные `QUICConfig`, security-настройки входящей доставки и свой handler. `ctx` отменяется при остановке приложения, например через `signal.NotifyContext`.

```go
package service

import (
    "context"
    "errors"
    "net/http"
    "time"

    "github.com/solodyagin/outgate-sdk/client"
    "github.com/solodyagin/outgate-sdk/delivery"
)

func Serve(ctx context.Context, tunnel client.QUICConfig,
    incoming delivery.HandlerConfig, handler http.Handler) error {
    c, err := client.New(client.Config{
        QUIC:             &tunnel,
        IncomingDelivery: &incoming,
        Handler:          handler,
    })
    if err != nil {
        return err
    }

    // New проверяет конфигурацию; соединение открывает Run.
    runResult := make(chan error, 1)
    go func() { runResult <- c.Run(ctx) }()

    // Для shutdown нужен отдельный контекст: ctx уже может быть отменён.
    shutdown := func() error {
        closeCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
        defer cancel()
        closeErr := c.Close(closeCtx)
        // Ждём фактического завершения handlers и callbacks.
        return errors.Join(closeErr, <-runResult)
    }

    readyCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
    err = c.WaitReady(readyCtx)
    cancel()
    if err != nil {
        return errors.Join(err, shutdown())
    }

    select {
    case err := <-runResult:
        return err
    case <-ctx.Done():
        return shutdown()
    }
}
```

`IncomingDelivery` проверяет подпись, binding и replay до передачи запроса вашему handler. Ему нужны verifier, durable replay store и callbacks текущей transport/grant/route/security policy. Настройка описана в [delivery](delivery/README.md); прочитать проверенную доставку в handler можно через `delivery.FromContext`. При собственном middleware можно не задавать `IncomingDelivery`, но тогда все эти проверки предоставляет приложение.

**Соединение и готовность — разные состояния.** `SecurityReady` по умолчанию `false`: один успешный TLS handshake не делает сервис готовым. В `tunnel.Session` передаются внешне проверенные `SecurityReady` и `SecurityDeadline`; приложение отвечает за актуальность security policy, её обновление через `SetSecurity` и окончательный отзыв через `Revoke`. Не устанавливайте gate в `true` просто для прохождения `WaitReady`. Если настроен `Session.ReadinessCheck`, флаг `Register.ReadinessCheckConfigured` должен ему соответствовать.

`Run` запускается один раз. `WaitReady` ждёт готовности, но не гарантирует её сохранения после возврата; текущее состояние доступно через `Status()`. При reconnect SDK сначала завершает старую сессию и её обработчики. Бизнес-запросы не переносятся и не повторяются автоматически. Обработчики и callbacks должны завершаться при отмене: срок `Close` ограничивает graceful drain, но фактический cleanup может ждать код приложения. Подробности — в [lifecycle клиента](client/README.md).

## Следующие шаги

| Задача | Руководство |
|---|---|
| Настроить QUIC, сертификаты, grant и ротацию credentials | [QUIC и credential sources](client/quic.md) |
| Принимать подписанные запросы и получать проверенный контекст | [Incoming delivery](delivery/README.md) |
| Отправлять подписанные межсервисные HTTPS-запросы | [ServiceHTTPClient](client/service_http.md) |
| Находить mount сервиса и строить логический запрос | [Discovery и NewServiceRequest](client/discovery.md) |
| Передавать пользовательскую JWT-делегацию | [User context и assertions](client/user.md) |
| Настроить durable защиту от replay | [SQLite replay store](replay/README.md) |

Исходящие HTTPS-вызовы используют отдельный service listener gateway и `Config.ServiceHTTP`, включая отдельный HMAC signing key. Это не запросы через QUIC tunnel. Ответственность за настройку listener и совместимые права остаётся у deployment.

## Ограничения и диагностика

- Входящий browser/user middleware, JWKS loader, WebSocket/Upgrade/Hijacker и WSS adapter остаются в работе. WSS wire codecs и state machine сами по себе не подключают транспорт.
- Security/revocation policy предоставляет интеграция. Подписанный вход сейчас ограничен security lease до 5 секунд, исходящий пользовательский вызов — до 30 секунд; продление этих leases ещё не реализовано. Учитывайте это при проектировании SSE и других длительных запросов.
- Если `WaitReady` не завершается, проверьте `Status().Connected`, `State`, `LastErrorCode`, security gate и readiness callback. `WaitReady` не запускает `Run` самостоятельно.
- `credential_unavailable` указывает на недоступный источник credentials; `invalid_config` — на отклонённые локальные настройки. Список безопасных кодов находится в [пакете client](client/client.go).
- Для публичных логов используйте `LastErrorCode` или код `client.Error`. Underlying errors и обёртки `http.Client` могут содержать URL, peer text и другие чувствительные данные.

## Разработка SDK

Начните с [карты контекста](docs/context-map.md). Низкоуровневые детали вынесены в [справочник wire primitives](docs/protocol-primitives.md), документацию [WSS state](wssstate/README.md), [session state](sessionstate/README.md), [HTTP signatures](httpsig/README.md), [JWT verifier](delegation/README.md) и QUIC-пакетов: [bootstrap/control](transport/quiccontrol/README.md), [HTTP/3](transport/quichttp/README.md), [service lifecycle](transport/quicsession/README.md).

Для локальных проверок нужны Python 3.12+ и Go из `go.mod`. Из корня checkout:

```bash
python3 -B tests/check.py full
```

В Windows используйте `python` вместо `python3`. Первая загрузка Go dependencies требует сети; после заполнения cache можно задать `GOPROXY=off`. Проверки используют локальные schema/fixtures и не требуют checkout gateway. Целевые проверки, fuzz и Windows compile описаны в [checks.md](docs/checks.md); версии dependencies, лицензии и SBOM — в [dependencies.md](docs/dependencies.md).

Нормативный контракт: [требования Outgate](https://github.com/solodyagin/outgate/blob/main/docs/requirements.md), [протокол](https://github.com/solodyagin/outgate/blob/main/docs/protocol.md), [credentials](https://github.com/solodyagin/outgate/blob/main/docs/credentials.md). Происхождение локальных schema/fixtures описано в [contract snapshot](docs/contract-snapshot.md). Лицензия SDK — [LICENSE](LICENSE).

Issuer revocation publication: [bounded mTLS Publisher](revocation/publisher.md)
uses explicit operation/epoch/CAS, strict receipts/safe errors and uncertain commit
handling with no automatic POST retry. Recipient fetching remains a separate
[Synchronizer](revocation/README.md) boundary.

Credential revocation v1: `protocol/v1.DecodeCredentialRevocationsResponse` /
`EncodeCredentialRevocationsResponse` проверяют independent scope=credential,
permanent service/SPKI/serial/grant/HMAC targets и freshness≤5s. Это codec,
не authentication или runtime wiring. Отдельный
[CredentialSQLite](revocation/credential-sqlite.md) хранит permanent tombstones и
выдаёт ограниченную revocation-check lease. [CredentialSynchronizer](revocation/credential-sync.md)
явно включает fixed-HTTPS mTLS polling≤2s с одним actual producer; runtime
wiring остаётся следующей работой. Нормативный контракт — [credential revocations](https://github.com/solodyagin/outgate/blob/main/docs/credential-revocations.md).

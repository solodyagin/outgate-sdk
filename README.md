# Outgate SDK для Go

Outgate SDK подключает ваш `http.Handler` к [шлюзу Outgate](https://github.com/solodyagin/outgate). Сервис сам открывает защищённое QUIC-соединение, а шлюз передаёт по нему запросы через HTTP/3. Публичный входящий порт сервису не нужен.

## Установка

Нужен Go 1.27.5 или новее. Из каталога своего Go-проекта установите версию, проверенную вместе с шаблоном сервиса:

```bash
go get github.com/solodyagin/outgate-sdk@v0.0.0-20261223073701-42a807c6b68e
```

Достаточно обычной зависимости Go. Для первого знакомства можно запустить [готовый стенд со шлюзом и сервисом](https://github.com/solodyagin/outgate/blob/main/docs/public-http-milestone.md).

## Что подготовить

Попросите администратора шлюза выдать или согласовать эти параметры:

| Что нужно | Куда передать |
|---|---|
| Адрес шлюза, имя TLS-сервера и доступ по UDP | `QUICConfig.Address` и `ServerName` |
| Доверенные центры сертификации и домен доверия | `ServerRoots`, `ClientRoots`, `TrustDomain` |
| Идентификаторы сервиса и экземпляра, версию и разрешённые пути | `QUICConfig.Register` |
| Сертификат, закрытый ключ, разрешение на развёртывание (deployment grant) и номер поколения этих данных | `QUICConfig.Credentials` |

В обычном режиме SDK использует TLS 1.3 с взаимной проверкой сертификатов. Как загрузить и обновлять сертификаты и разрешение через `client.FileCredentials`, описано в [руководстве по QUIC](client/quic.md).

## Подключить обработчик и дождаться готовности

Пример показывает функцию для вашего приложения. Передайте в неё подготовленные параметры QUIC, свой `http.Handler` и настройки входящей доставки. Для `IncomingDelivery` настройте проверку подписи, хранилище для защиты от повторной отправки запросов и функции проверки действующих прав. Подробности собраны в [руководстве по входящей доставке](delivery/README.md).

`Run` запускает подключение. `WaitReady` ждёт, пока сервис сможет принимать запросы. Один успешный обмен TLS этого не гарантирует: начальное значение `SecurityReady` — `false`. Приложение передаёт проверенное состояние и его срок через `QUICConfig.Session`, а изменения — через `SetSecurity`. Если задана проверка готовности приложения, укажите это также в `Register.ReadinessCheckConfigured`.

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

    // Для завершения нужен отдельный контекст: ctx уже может быть отменён.
    shutdown := func() error {
        closeCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
        defer cancel()
        closeErr := c.Close(closeCtx)
        // Ждём завершения обработчиков и функций проверок.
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

Для остановки передайте в функцию контекст, который отменяется по сигналу приложения. Обработчики и функции проверок должны реагировать на отмену. Срок `Close` ограничивает время штатного завершения запросов, а выход из `Run` может ждать завершения кода приложения. Текущее состояние доступно через `Status()`. Подробности — в [руководстве по работе клиента](client/README.md).

## Защищённые запросы и события

- Для входящих подписанных запросов можно включить продление допуска через `Renewal`, `BindRenewal` и `NativeExpiry`. Приложение предоставляет проверку действующих прав. [Руководство по продлению допуска](delivery/README.md)
- Для проверки JWT есть загрузчик JWKS — набора открытых ключей издателя. Адрес загрузки и доверие к издателю настраивает приложение. [Загрузчик JWKS](delegation/jwks.md)
- На защищённом SSE-маршруте приложение проверяет пользователя и привязывает сессию. SDK проверяет срок допуска и отзыв, ограничивает число открытых потоков на пару «издатель и идентификатор сессии» и освобождает место после завершения обработки. [Публичные SSE-потоки](delivery/public-session.md)

SDK поддерживает потоковую передачу HTTP/3 и [внутренний WebSocket CONNECT](transport/quichttp/README.md) на обратном QUIC. Пакет [transport/wss](transport/wss/README.md) предоставляет WSS с mTLS, HTTP и прикладными WebSocket-каналами. Владелец WSS-сессии явно связывает её с авторизацией, маршрутизацией и завершением работы.

## Что дальше

| Задача | Руководство |
|---|---|
| Отправлять подписанные межсервисные HTTPS-запросы | [ServiceHTTPClient](client/service_http.md) |
| Находить точки подключения других сервисов | [Обнаружение сервисов](client/discovery.md) |
| Передавать подтверждённые сведения о пользователе | [Делегирование пользователя](client/user.md) |
| Настроить хранилище для защиты от повторной отправки запросов | [SQLite](replay/README.md) |

Если сервис не готов, проверьте `Status().Connected`, `State`, `LastErrorCode` и срок действующего допуска. Для журналов используйте безопасный код ошибки: исходная ошибка может содержать адрес узла или другие чувствительные сведения.

## Разработка SDK

Начните с [карты проекта](docs/context-map.md). Полная локальная проверка запускается командой `python3 -B tests/check.py full` из корня репозитория. В Windows используйте `python`. Требования к окружению и выборочные проверки описаны в [руководстве по проверкам](docs/checks.md).

[Лицензия MIT](LICENSE).

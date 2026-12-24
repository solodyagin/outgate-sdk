# Защищённые публичные SSE и WebSocket

`PublicConfig.Session` включает продление допуска на точных декодированных
путях preserve mount. `Paths` задаёт SSE-маршруты, `WebSocketPaths` —
отдельные маршруты HTTP/1.1 WebSocket Upgrade. Для обоих используется GET без
тела и trailers. Признаки подписанной доставки ведут к отказу на этих маршрутах.
Для остальных публичных запросов сохраняется обычный допуск до пяти секунд.

Для подключения нужны три независимые проверки:

- `PublicConfig.Authorize` проверяет peer, точную регистрацию и актуальность
  допуска. При продлении SDK требует тот же binding на том же транспорте.
- `PublicSessionConfig.Authenticate` проверяет browser credentials и
  прикладные права в admission context. После успешной проверки callback
  один раз вызывает `delivery.BindUserSession(r.Context(), identity)`.
  Callback получает метаданные запроса, включая заголовки, с пустым телом.
  Для отказа можно вернуть
  `delivery.ErrDelivery`, `delivery.ErrForbidden` или `delivery.ErrUnavailable`.
- `PublicSessionConfig.CheckUser` проверяет issuer, sid, jti и key ID
  подтверждённой сессии из доказанной API identity. Можно подключить
  `revocation.SQLite.CheckUser` через обёртку, преобразующую `revocation.ErrRevoked`
  в `delivery.ErrForbidden`. Callback возвращает актуальный срок до 30 секунд.
  Продление всё равно ограничено более коротким transport lease.

Пример подключения в сервисе с уже настроенными `authorizePublic`,
`authenticateBrowser` и `checkUser`:

```go
pool, err := delivery.NewSecurityRenewal(delivery.RenewalOptions{
    MaxActive: 64,
    MaxPerPublicSession: 10,
})
if err != nil {
    return err
}
incoming.Public = &delivery.PublicConfig{
    Authorize: authorizePublic,
    Session: &delivery.PublicSessionConfig{
        Paths:          []string{"/api/events"},
        WebSocketPaths: []string{"/api/socket"},
        Renewal: pool,
        Authenticate: func(r *http.Request) error {
            identity, err := authenticateBrowser(r)
            if err != nil {
                return err
            }
            return delivery.BindUserSession(r.Context(), identity)
        },
        CheckUser: checkUser,
    },
}
```

`incoming.NativeExpiry` обязателен. Прикладной обработчик SSE или WebSocket может
получить подтверждённые координаты через `delivery.PublicUserSession(r.Context())`.
Этот context содержит локально проверенную identity. Привязка не создаёт
межсервисную подпись, caller или assertion для следующего сервиса.

SDK резервирует место в `SecurityRenewal` до аутентификации. После проверки
пользователя применяется `MaxPerPublicSession` по точной паре `issuer` и `sid`
в том же пуле. По умолчанию разрешено до десяти потоков на пару. У JWT с
разными `jti` одной сессии общий лимит для SSE и WebSocket. Исчерпание лимита возвращает
`429` с `Retry-After: 1` до вызова прикладного обработчика. Оба слота остаются
занятыми до завершения обработчика и очистки проверки допуска, даже если
HTTP/3 stream уже сброшен.
SDK перепроверяет исходный допуск и пользователя не реже раза в секунду.
Абсолютный срок ограничен сроком peer certificate, сроком пользователя и
15 минутами с начала admission. Отзыв, смена binding, сбой проверки или
истечение срока отменяют context. На HTTP/3 SDK сбрасывает конкретный stream.
Владелец сервиса сохраняет stores до завершения handlers и observers.

На маршруте WebSocket транспорт должен предоставить `http.Hijacker`. Приложение
проверяет Origin, завершает handshake, читает и пишет WebSocket-кадры. После
возврата прикладного обработчика SDK удерживает допуск и слот, пока соединение
открыто. SDK продолжает проверять тот же binding и пользователя. Отзыв или
истечение допуска закрывает соединение. Закрытие приложением или обнаруженная
необратимая ошибка ввода-вывода завершает его владение. Слот освобождается после
закрытия соединения, возврата обработчика и завершения проверок. `Handler.Shutdown`
учитывает открытое соединение. Для reverse QUIC SDK предоставляет виртуальный
HTTP/1.1 с Hijacker поверх [внутреннего CONNECT](../transport/quichttp/README.md).
Публичный Upgrade на шлюзе и транспорт WSS требуют отдельной интеграции.

Проверка SSE использует настоящий reverse HTTP/3, доверенный TLS и локальное
устойчивое хранилище отзывов. На одном соединении проверяются квота сессии,
разные issuer с одинаковым sid, удержание слота после reset и его повторное
использование после фактического завершения.

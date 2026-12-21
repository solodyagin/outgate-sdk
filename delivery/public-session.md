# Защищённые публичные SSE-потоки

`PublicConfig.Session` включает продление допуска для указанных SSE-маршрутов.
`Paths` содержит точные декодированные пути на preserve mount. SDK принимает
на них GET без тела, trailers и Upgrade. Признаки подписанной доставки ведут к
отказу на этих маршрутах. Для остальных публичных запросов сохраняется обычный
допуск до пяти секунд.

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
pool, err := delivery.NewSecurityRenewal(delivery.RenewalOptions{MaxActive: 64})
if err != nil {
    return err
}
incoming.Public = &delivery.PublicConfig{
    Authorize: authorizePublic,
    Session: &delivery.PublicSessionConfig{
        Paths: []string{"/api/events"},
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

`incoming.NativeExpiry` обязателен. Перед выдачей SSE событий handler может
получить подтверждённые координаты через `delivery.PublicUserSession(r.Context())`.
Этот context содержит локально проверенную identity. Привязка не создаёт
межсервисную подпись, caller или assertion для следующего сервиса.

SDK резервирует место до аутентификации. Глобальный лимит задаётся пулом
`SecurityRenewal` и действует до фактического завершения handler и observer.
SDK перепроверяет исходный допуск и пользователя не реже раза в секунду.
Абсолютный срок ограничен сроком peer certificate, сроком пользователя и
15 минутами с начала admission. Отзыв, смена binding, сбой проверки или
истечение срока отменяют context. На HTTP/3 SDK сбрасывает конкретный stream.
Владелец сервиса сохраняет stores до завершения handlers и observers.

Проверка SDK использует настоящий reverse HTTP/3, доверенный TLS, локальный
durable recipient store и отдельные SSE-потоки на одном соединении. Интеграция
прикладного browser JWT и SDK API в CLI стенда, приёмка WebSocket/Hijack и
проверки per-session quotas выполняются отдельно.

# Snapshot контракта

Нормативный источник — gateway repository [solodyagin/outgate](https://github.com/solodyagin/outgate), [ТЗ](https://github.com/solodyagin/outgate/blob/main/docs/requirements.md) и [протокол](https://github.com/solodyagin/outgate/blob/main/docs/protocol.md).

Обновлённый snapshot от 2026-11-22: gateway revision `fb4d1986457375184a5469877568b07b074d9ace`. Schema и весь corpus скопированы побайтово; minor 1 добавляет negotiated QUIC quiescent fence, сохраняя прежние minor-0 bootstrap/control bytes. Это тестовые данные и schema, а не dependency на gateway.

При изменении контракта сначала согласуйте ТЗ, protocol/schema и golden corpus в gateway. Затем скопируйте schema и весь corpus в те же пути SDK, обновите source revision здесь и выполните verifier в обоих repositories, SDK race/vet и отдельный Windows compile. Нормативные fixtures нельзя менять только ради прохождения SDK tests.

Для соседних checkout выполните из корня gateway:

```bash
cmp docs/protocol.schema.json ../outgate-sdk/docs/protocol.schema.json
diff -r tests/fixtures/protocol/v1 ../outgate-sdk/tests/fixtures/protocol/v1
```

SDK tests используют только локальный snapshot; parent checkout, сеть, локальные replace и go.work не требуются. Python verifier выполняет sanity checks, а не полную JSON Schema validation или adapter integration.

Discovery v1 snapshot от 2026-11-26: gateway revision `95f688e877bcd644e9c6bcc9c8dcd6bba314ce05`, `docs/discovery.schema.json` и `tests/fixtures/discovery/v1/` скопированы побайтово. Новая service-listener response schema не меняет tunnel minor/ALPN/control corpus. Codec tests используют только SDK checkout; gateway выполняет полную JSON Schema validation в CI, а `python tests/fixtures/discovery/v1/verify.py` — переносимую offline sanity-проверку response fixtures.

User revocations v1 snapshot от 2026-12-02: нормативный gateway
revision `0a5025c44c2e5530ab438bbbb2766fcd8fa663f5`.
`docs/user-revocations.schema.json` и `tests/fixtures/revocations/v1/` скопированы
побайтово. Контракт описан в gateway `docs/revocations.md`, protocol §9.5 и ТЗ
§5.5.4. User-only HTTPS codec не меняет tunnel minor и не подтверждает наличие
production source/endpoint или credential revocation sync.

```bash
cmp docs/user-revocations.schema.json ../outgate-sdk/docs/user-revocations.schema.json
diff -r tests/fixtures/revocations/v1 ../outgate-sdk/tests/fixtures/revocations/v1
```


Issuer session-revocations v1 snapshot от 2026-12-02: gateway
revision `d307a45d1e7d165eb5a05b3d380311b973b6591c`.
`docs/session-revocations.schema.json` и `tests/fixtures/session-revocations/v1/`
скопированы побайтово. Нормативный source — gateway `docs/session-revocations.md`,
protocol §9.6 и ТЗ §5.5.4/§5.5.6. Это отдельные request/receipt/error documents,
не tunnel message; codec не подтверждает publisher auth, UUID time window,
retention, CAS или commit.

```bash
cmp docs/session-revocations.schema.json ../outgate-sdk/docs/session-revocations.schema.json
diff -r tests/fixtures/session-revocations/v1 ../outgate-sdk/tests/fixtures/session-revocations/v1
```

Credential revocations v1 snapshot от 2026-12-05: нормативный gateway revision
`c77dc077be45df4e471253d71ab873651295d61a`. `docs/credential-revocations.schema.json` и
`tests/fixtures/credential-revocations/v1/` скопированы побайтово. Контракт —
gateway docs/credential-revocations.md, protocol §9.7 и ТЗ §5.5.1/§5.5.4.
Это independent HTTPS scope=credential с permanent credential targets и bounded
freshness≤5s. User corpus/tunnel minor/ALPN не менялись. Codec не является durable
source/store, endpoint, HTTPS synchronizer или production authority.

```bash
cmp docs/credential-revocations.schema.json ../outgate-sdk/docs/credential-revocations.schema.json
diff -r tests/fixtures/credential-revocations/v1 ../outgate-sdk/tests/fixtures/credential-revocations/v1
```

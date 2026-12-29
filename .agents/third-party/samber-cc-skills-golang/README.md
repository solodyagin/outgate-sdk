# Навыки Go для Outgate

Источник — [samber/cc-skills-golang](https://github.com/samber/cc-skills-golang/tree/545e9d9aaf00df6a5ac8ff6c7bb3f977a6621bbf).
Ревизия `545e9d9aaf00df6a5ac8ff6c7bb3f977a6621bbf`. [MIT](LICENSE), © 2026 Samuel Berthe.
В каждом из трёх репозиториев хранятся одинаковые копии 25 каталогов из `skills/`.
Примеры конфигураций, Go-модуля, Makefile и CI внутри навыков относятся к справочным материалам.
Правила применения приведены в [AGENTS.md](../../../AGENTS.md).

## Установленные навыки

- [golang-code-style](../../skills/golang-code-style/SKILL.md)
- [golang-naming](../../skills/golang-naming/SKILL.md)
- [golang-documentation](../../skills/golang-documentation/SKILL.md)
- [golang-lint](../../skills/golang-lint/SKILL.md)
- [golang-design-patterns](../../skills/golang-design-patterns/SKILL.md)
- [golang-project-layout](../../skills/golang-project-layout/SKILL.md)
- [golang-structs-interfaces](../../skills/golang-structs-interfaces/SKILL.md)
- [golang-data-structures](../../skills/golang-data-structures/SKILL.md)
- [golang-refactoring](../../skills/golang-refactoring/SKILL.md)
- [golang-concurrency](../../skills/golang-concurrency/SKILL.md)
- [golang-context](../../skills/golang-context/SKILL.md)
- [golang-error-handling](../../skills/golang-error-handling/SKILL.md)
- [golang-safety](../../skills/golang-safety/SKILL.md)
- [golang-security](../../skills/golang-security/SKILL.md)
- [golang-performance](../../skills/golang-performance/SKILL.md)
- [golang-benchmark](../../skills/golang-benchmark/SKILL.md)
- [golang-troubleshooting](../../skills/golang-troubleshooting/SKILL.md)
- [golang-testing](../../skills/golang-testing/SKILL.md)
- [golang-continuous-integration](../../skills/golang-continuous-integration/SKILL.md)
- [golang-observability](../../skills/golang-observability/SKILL.md)
- [golang-database](../../skills/golang-database/SKILL.md)
- [golang-cli](../../skills/golang-cli/SKILL.md)
- [golang-dependency-management](../../skills/golang-dependency-management/SKILL.md)
- [golang-modernize](../../skills/golang-modernize/SKILL.md)
- [golang-gopls](../../skills/golang-gopls/SKILL.md)

## Ссылки в исходной ревизии

В материалах по документации ссылки из `references/project-docs.md` и `references/library.md`
на `./templates/` ведут к шаблонам, которые фактически лежат в [assets/templates](../../skills/golang-documentation/assets/templates/).
В `golang-troubleshooting/references/methodology.md` ссылка `./SKILL.md` означает
[основной файл навыка](../../skills/golang-troubleshooting/SKILL.md).
Ссылки на LICENSE в примерах README относятся к будущему проекту.

## Обновление

1. Выберите полный SHA коммита источника. Проверьте лицензию, изменения инструкций, примеров и ссылок.
2. Во временном каталоге получите указанную ревизию. Скопируйте только перечисленные выше каталоги из `skills/` в `.agents/skills/` с заменой старых версий этих каталогов. Сохраните скрытые файлы. Остальные навыки не трогайте.
3. Скопируйте исходный LICENSE рядом с этим файлом и обновите SHA и ссылки во всех трёх репозиториях.
4. Сверьте файлы с исходным деревом Git, включая игнорируемые шаблоны. Проверьте YAML, совпадение имён с каталогами, локальные ссылки, отсутствие персональных путей и результат `git diff --cached --check`. Сравните `GOWORK=off go list -mod=readonly ./...` до и после обновления.

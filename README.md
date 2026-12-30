<p align="center">
  <img width="100%" src="docs/banner.svg" alt="Secretik — Одноразовые ссылки на текст и файлы" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Go-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go" />
  <img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?style=flat-square&logo=postgresql&logoColor=white" alt="PostgreSQL 16" />
  <img src="https://img.shields.io/badge/Docker%20Compose-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker Compose" />
  <img src="https://img.shields.io/badge/Web%20Crypto-AES--256--GCM-2ea043?style=flat-square" alt="AES-256-GCM" />
  <a href="https://github.com/SlyqeN/one-time-secret/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/SlyqeN/one-time-secret/ci.yml?branch=main&style=flat-square&label=CI" alt="CI" /></a>
</p>

<p align="center">
  <a href="#как-работает">Как работает</a> &nbsp;·&nbsp;
  <a href="#запуск-и-проверка">Запуск и проверка</a> &nbsp;·&nbsp;
  <a href="#где-смотреть-код">Где смотреть код</a> &nbsp;·&nbsp;
  <a href="#схемы">Схемы</a> &nbsp;·&nbsp;
  <a href="#тесты">Тесты</a>
</p>

Когда нужно передать коллеге временный доступ, не хочется оставлять пароль в истории чата. В **Secretik** отправитель выбирает срок действия и передаёт ссылку или QR-код. Получатель может открыть страницу, не расходуя ссылку. Содержимое выдаётся только по кнопке «Вскрыть и прочитать».

<p align="center">
  <img src="docs/interface.png" width="96%" alt="Создание одноразовой ссылки в Secretik" />
</p>

## Как работает

Что произойдёт, если открыть ссылку в двух вкладках?

Обе вкладки могут проверить статус через `GET /api/v1/secret/{slug}/status`. При чтении они отправляют `POST /api/v1/secret/{slug}`. [Обработчик запроса](internal/server/handlers.go#L166) вызывает [`ConsumeSecret`](internal/database/database.go#L562), где PostgreSQL блокирует строку секрета через `FOR UPDATE OF s`.

Первый запрос меняет статус, удаляет зашифрованное содержимое из `secret_payloads` и записывает событие в журнал. Всё это происходит в одной транзакции. Второй запрос видит уже изменённый статус и получает `404`.

У такого решения есть цена: если после фиксации транзакции оборвётся соединение, повторно скачать сообщение уже не получится. Одноразовой здесь является выдача на сервере. Сохранить уже полученный текст или файл адресат может.

## Запуск и проверка

Нужны Docker Compose и Python 3 для создания локального `.env`. В корне проекта выполните:

```sh
python -c "from secrets import token_hex; open('.env', 'x').writelines(k+'='+token_hex(32)+'\n' for k in ('POSTGRES_PASSWORD','MASTER_ENCRYPTION_KEY','ADMIN_PASSWORD'))"
docker compose up --build
```

Команда создаёт три независимых значения и не перезаписывает существующий файл. Без Python можно заполнить [`.env.example`](.env.example) вручную и сохранить как `.env`: по 64 случайных шестнадцатеричных символа на каждое пустое поле.

1. Откройте [localhost:8888](http://localhost:8888), введите тестовое сообщение и нажмите «Зашифровать и создать ссылку».
2. Скопируйте ссылку в две вкладки. Откройте сообщение в первой и попробуйте прочитать его во второй.
3. Для второго сценария задайте пароль при создании сообщения. После трёх ошибок сервер блокирует ссылку и удаляет содержимое.

Проверка доступности: [`GET /health`](http://localhost:8888/health). Остановка: `docker compose down`. При повторном запуске используйте тот же `.env`: ключ нужен для ранее созданных сообщений.

## Где смотреть код

| Задача | Реализация |
| --- | --- |
| Передать текст или вложение до 2 МиБ | [Клиент](internal/server/web/js/main.js#L462) шифрует содержимое через Web Crypto API. Ключ входит во фрагмент ссылки после `#`. Если пароль не установлен, для чтения достаточно полной ссылки. |
| Удалять просроченные данные | [Фоновая очистка](internal/database/database.go#L317) выбирает записи с `SKIP LOCKED`, пропуская занятые строки. Метаданные и история событий хранятся отдельно от содержимого. |
| Разграничить права | [Маршруты API](internal/server/routes.go) разделяют доступ гостя, владельца и администратора. В личном кабинете можно отозвать ссылку, в панели администратора — проверить журнал и выгрузить отчёт. |

## Схемы

<details>
<summary>Показать архитектуру, схему PostgreSQL и диаграмму взаимодействия</summary>
<br />

**Архитектура сервиса**

<img src="docs/architecture.png" width="100%" alt="Архитектура Secretik" />

**Схема базы данных (PostgreSQL 16)**

<img src="docs/er-diagram.png" width="100%" alt="ER-диаграмма PostgreSQL" />

**Последовательность обмена и жизненный цикл**

<img src="docs/sequence-interaction.png" width="100%" alt="Диаграмма взаимодействия Secretik" />

См. также: [Жизненный цикл сообщения](docs/secret-lifecycle.png).

</details>

## Тесты

```sh
go test ./...
npm ci
npm test
python -X utf8 tests/test_design.py
```

Без `TEST_DATABASE_URL` интеграционные тесты HTTP API пропускаются. **Тесты пересоздают таблицы** — для них нужна отдельная пустая PostgreSQL. [GitHub Actions](.github/workflows/ci.yml) поднимает такую базу на время проверки и запускает Go с `-race`. Среди сценариев — [повторное чтение](internal/server/server_test.go#L198), [блокировка после трёх ошибок](internal/server/server_test.go#L242) и [истечение срока](internal/server/server_test.go#L319).

В веб-клиент включены [jsQR](internal/server/web/vendor/jsQR.LICENSE.txt) и шрифт [Golos Text](internal/server/web/fonts/OFL.txt).

---

<p align="center">
  <a href="https://github.com/SlyqeN">← Все проекты в профиле @SlyqeN</a>
</p>

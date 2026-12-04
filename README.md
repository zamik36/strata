# Strata Object Store

Проект компактного S3-совместимого хранилища на Rust для небольших команд, которым важны размер данных на диске и задержка чтения диапазона. Рабочая гипотеза — прозрачное сжатие независимых фреймов, измеримая до миграции экономия и перенос поколений без повторного сжатия.

**Текущий этап — локальный S3-сервер для разработки.** AWS CLI и boto3 могут записать объект, прочитать диапазон и проверить результат после перезапуска. Сервер работает в одном процессе и слушает loopback по HTTP или HTTPS. Приложениям можно выдать отдельные ключи на один бакет. Проверены перезапуск процесса и восстановление снимка на Windows и Linux. [Roadmap](ROADMAP.md)

## Запуск сервера

Для сборки сервера нужны Rust, Cargo и компилятор C/C++. На Windows x86-64 AWS-LC может использовать предсобранные объекты NASM, включённые в зависимости проекта. [Требования AWS-LC для Windows](https://aws.github.io/aws-lc-rs/requirements/windows)

Сервер берёт тестовые учётные данные из `AWS_ACCESS_KEY_ID` и `AWS_SECRET_ACCESS_KEY`, заданных в окружении. Для клиента задайте те же значения. В первом терминале:

```sh
cargo run --locked --release -p strata-server -- --data-dir ./strata-data --listen 127.0.0.1:3900
```

Во втором терминале (PowerShell) запишите этот README и прочитайте первые 64 байта:

```powershell
$env:AWS_REQUEST_CHECKSUM_CALCULATION = 'when_required'
$env:AWS_RESPONSE_CHECKSUM_VALIDATION = 'when_required'
$env:AWS_DEFAULT_REGION = 'us-east-1'
$endpoint = 'http://127.0.0.1:3900'
aws --endpoint-url $endpoint s3api create-bucket --bucket demo-bucket
aws --endpoint-url $endpoint s3api put-object --bucket demo-bucket --key readme --body README.md
aws --endpoint-url $endpoint s3 ls s3://demo-bucket/
aws --endpoint-url $endpoint s3api get-object --bucket demo-bucket --key readme --range bytes=0-63 first64.bin
```

Сервер принимает single-part PUT с известной длиной до 16 МиБ. Список операций, ограничения метаданных и настройки клиентов приведены в [профиле S3](docs/S3.md).

### Запуск с HTTPS

Подготовьте цепочку сертификатов в PEM, начиная с серверного сертификата, и соответствующий незашифрованный закрытый ключ в отдельном файле. В этом примере сертификат должен содержать `DNS:localhost` в Subject Alternative Name. Оба файла читаются при запуске.

```sh
cargo run --release --locked -p strata-server -- --data-dir ./strata-data --listen 127.0.0.1:3900 --tls-cert ./server-chain.pem --tls-key ./server-key.pem
```

Для сертификата от собственного центра сертификации задайте путь к доверенному CA в терминале клиента. Используйте те же учётные данные, регион и настройки checksum, что в примере выше.

```powershell
$env:AWS_CA_BUNDLE = (Resolve-Path ./ca.pem).Path
aws --endpoint-url https://localhost:3900 s3api list-buckets
```

### Ключ для приложения

Администратор использует пару ключей из окружения сервера. Чтобы выдать приложению доступ на чтение бакета `telemetry`, создайте файл `bucket-keys.json` и передайте серверу дополнительный аргумент `--bucket-keys ./bucket-keys.json`.

```json
[
  {
    "access_key_id": "telemetry-reader",
    "secret_env": "STRATA_TELEMETRY_READER_SECRET",
    "bucket": "telemetry",
    "access": "read"
  }
]
```

Задайте секрет в переменной `STRATA_TELEMETRY_READER_SECRET` процесса сервера. Приложение использует `telemetry-reader` как AWS access key ID и тот же секрет как AWS secret access key. Режим `read-write` дополнительно разрешает запись и удаление объектов. Управление бакетами доступно администратору. Изменения прав и секретов вступают в силу после перезапуска.

### Метрики узла

Добавьте к команде запуска `--metrics-listen 127.0.0.1:3901`. Метрики доступны локально по отдельному HTTP-порту. Его можно опрашивать даже при использовании HTTPS на порту S3.

```sh
curl http://127.0.0.1:3901/metrics
```

`strata_s3_requests_total` считает ответы по HTTP-методу и классу статуса. Например, увеличение `{method="PUT",status_class="4xx"}` показывает, сколько запросов записи получили клиентскую ошибку. `strata_s3_requests_in_flight` показывает число запросов, для которых обработчик ещё готовит ответ. При скачивании объекта счётчик активных запросов уменьшается, когда готовы заголовки ответа. Оба показателя начинаются с нуля при запуске. Порт метрик доступен локальным процессам без учётных данных.

## Перенос данных

После остановки сервера экспортируйте достижимые поколения и восстановите их в новый каталог. Обе команды требуют свободного имени каталога назначения. Затем можно запустить сервер с `--data-dir ./strata-restored`.

```sh
cargo run --locked --release -p strata-store --bin strata-admin -- export ./strata-data ./strata-snapshot
cargo run --locked --release -p strata-store --bin strata-admin -- restore ./strata-snapshot ./strata-restored
```

Для очистки остановленного хранилища команда `strata-admin gc ./strata-data` проверяет каталог и выводит число и размер кандидатов. Параметр `--apply` удаляет проверенные недостижимые поколения.

## Проверка сжатия отдельного файла

Нужны стабильный Rust с Cargo и C-компилятор для zstd. Из корня репозитория запустите:

```sh
cargo test --locked --workspace
cargo run --release --locked --example profile -- README.md
```

Подставьте свой JSONL, Parquet, архив или другой файл. Программа читает его частями, кодирует каждый фрейм и сверяет декодированные байты с оригиналом. В отчёте `logical_bytes` — размер входа, `frame_bytes` — сумма размеров фреймов с заголовками. Для пустого потока оба счётчика равны нулю. Аргумент `-` читает stdin. Утилита не выгружает данные в сеть и не меняет входной файл.

## Проект

| Документ | Содержание |
|---|---|
| [Анализ рынка](docs/MARKET.md) | Конкуренты, подтверждённые ограничения и гипотезы для интервью |
| [Архитектура](docs/ARCHITECTURE.md) | Путь записи/чтения, модель сбоев, переносимость и предложение по кластеру |
| [Матрица S3](docs/S3.md) | Границы API и клиентские проверки |
| [Протокол измерений](docs/EVALUATION.md) | Корпус, сравнение с аналогами и пороги принятия решений |
| [Strata и Garage](docs/COMPARISON.md) | Пять пар прогонов на одном узле, пропускная способность, p99, занятые блоки и исходные данные |
| [Базовый прогон Garage](docs/GARAGE-BASELINE.md) | Два замера на Linux при 2 vCPU и 1 ГиБ RAM, версия образа и воспроизводимый стенд |
| [Граф знаний](docs/KNOWLEDGE.md) | Связь между источниками, решениями, гипотезами и тестами |
| [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) | Завершённые работы, очередность и условия выхода |

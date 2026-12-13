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
$env:AWS_DEFAULT_REGION = 'us-east-1'
$endpoint = 'http://127.0.0.1:3900'
aws --endpoint-url $endpoint s3api create-bucket --bucket demo-bucket
aws --endpoint-url $endpoint s3api put-object --bucket demo-bucket --key readme --body README.md
aws --endpoint-url $endpoint s3 ls s3://demo-bucket/
aws --endpoint-url $endpoint s3api get-object --bucket demo-bucket --key readme --range bytes=0-63 first64.bin
```

Для single-part PUT до 16 МиБ, GET и HEAD проверены штатные настройки checksum в boto3 1.36.0 и AWS CLI 2.23.0. Чтобы получить сохранённую сумму без скачивания объекта, выполните `aws --endpoint-url $endpoint s3api head-object --bucket demo-bucket --key readme --checksum-mode ENABLED`. [Поддерживаемые операции](docs/S3.md)

### Загрузка файла частями

Для объектов до 1 ГиБ поддерживается multipart с настройками checksum по умолчанию. Пример проверен с boto3 и botocore 1.36.0, s3transfer 0.11.3. Файл `archive.bin` размером от 16 МиБ клиент делит на части по 8 МиБ. Сервер опубликует объект после проверки и сборки частей.

AWS CLI 2.23.0 передаёт части с CRC64NVME, boto3 classic использует CRC32. Для файла размером 21 МиБ проверены оба клиента по HTTP и HTTPS. [Результаты проверки](docs/MULTIPART.md#профили-клиентов)

```powershell
aws --endpoint-url $endpoint s3 cp ./archive.bin s3://demo-bucket/archive
aws --endpoint-url $endpoint s3api head-object --bucket demo-bucket --key archive --checksum-mode ENABLED
```

```python
import boto3
from boto3.s3.transfer import TransferConfig
from botocore.config import Config

s3 = boto3.client(
    "s3", endpoint_url="http://127.0.0.1:3900", region_name="us-east-1",
    config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
)
transfer = TransferConfig(multipart_threshold=16 * 1024**2, multipart_chunksize=8 * 1024**2,
                          max_concurrency=2, preferred_transfer_client="classic")
s3.upload_file("archive.bin", "demo-bucket", "archive", Config=transfer)
print(s3.head_object(Bucket="demo-bucket", Key="archive")["ETag"])
```

### Управление multipart-сессиями

Чтобы найти потерянный ID, запросите список активных сессий бакета. Ключ приложения с `read-write` видит свои загрузки, администратор — все загрузки в бакете. В том же терминале PowerShell можно создать и отменить сессию:

```powershell
$id = aws --endpoint-url $endpoint s3api create-multipart-upload --bucket demo-bucket --key archive --query UploadId --output text
aws --endpoint-url $endpoint s3api list-multipart-uploads --bucket demo-bucket
aws --endpoint-url $endpoint s3api abort-multipart-upload --bucket demo-bucket --key archive --upload-id $id
```

Сессии и записанные части переживают перезапуск и перенос снимка. Для сборки требуется место под выходной объект. Файлы частей после отмены и завершения освобождает офлайн-GC. [Границы поддержки](docs/S3.md#multipart-сессии)

### Запуск с HTTPS

Подготовьте цепочку сертификатов в PEM, начиная с серверного сертификата, и соответствующий незашифрованный закрытый ключ в отдельном файле. В этом примере сертификат должен содержать `DNS:localhost` в Subject Alternative Name. Оба файла читаются при запуске.

```sh
cargo run --release --locked -p strata-server -- --data-dir ./strata-data --listen 127.0.0.1:3900 --tls-cert ./server-chain.pem --tls-key ./server-key.pem
```

Для сертификата от собственного центра сертификации задайте путь к доверенному CA в терминале клиента. Используйте те же учётные данные и регион, что в примере выше.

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
    "access": "read",
    "max_in_flight": 4
  }
]
```

Задайте секрет в переменной `STRATA_TELEMETRY_READER_SECRET` процесса сервера. Приложение использует `telemetry-reader` как AWS access key ID и тот же секрет как AWS secret access key. Режим `read-write` дополнительно разрешает запись и удаление объектов, а также управление собственными multipart-загрузками. Управление бакетами доступно администратору. Изменения прав и секретов вступают в силу после перезапуска.

В примере `max_in_flight` разрешает приложению до четырёх одновременных операций. Пятое чтение при занятых местах получит `503 SlowDown`. Допустимы целые числа от 1 до 16. Если поле пропущено, действует общий предел узла в 16 соединений. Два ключа одного бакета могут иметь разные лимиты.

### Метрики узла

Добавьте к команде запуска `--metrics-listen 127.0.0.1:3901`. Метрики доступны локально по отдельному HTTP-порту. Его можно опрашивать даже при использовании HTTPS на порту S3.

```sh
curl http://127.0.0.1:3901/metrics
```

`strata_s3_requests_total` считает ответы по HTTP-методу и классу статуса. Например, увеличение `{method="PUT",status_class="4xx"}` показывает, сколько запросов записи получили клиентскую ошибку. `strata_s3_requests_in_flight` показывает число запросов, для которых обработчик ещё готовит ответ. При скачивании объекта счётчик активных запросов уменьшается, когда готовы заголовки ответа. Оба показателя начинаются с нуля при запуске. Порт метрик доступен локальным процессам без учётных данных.

### Диагностика одного запроса

Берите ID из заголовка `x-amz-request-id` или из поля `ResponseMetadata.RequestId` в boto3. Запустите сервер с `--log-requests`, чтобы находить ответ по этому ID в stderr. Например, строка `s3 request_id=… status=404` связывает ответ клиенту с ошибкой на узле. Статус записывается при подготовке заголовков. По нему нельзя определить, получил ли клиент всё тело.

Журнал выключен по умолчанию. С флагом сервер выделяет для него отдельный поток и очередь на 1024 записи. Если вывод отстаёт, сервер продолжает обслуживать S3. После возобновления записи строка `s3 request_logs_dropped=N` показывает число пропущенных записей. Остановка процесса может оборвать вывод очереди.

## Перенос данных

После остановки сервера экспортируйте достижимые поколения и восстановите их в новый каталог. Обе команды требуют свободного имени каталога назначения. Затем можно запустить сервер с `--data-dir ./strata-restored`.

```sh
cargo run --locked --release -p strata-store --bin strata-admin -- export ./strata-data ./strata-snapshot
cargo run --locked --release -p strata-store --bin strata-admin -- restore ./strata-snapshot ./strata-restored
```

**Обновление с v1–v7.** Остановите старый сервер и выполните обе команды выше утилитой новой версии. Экспорт создаст снимок v8. Для v1/v2 он возьмёт даты из файлов поколений. Если дата выходит за пределы 1601–9999 годов UTC, экспорт завершится ошибкой. Начиная с v3 сохраняются даты из каталога, с v4 — записанные CRC, с v5 — активные сессии, с v6 — их части, с v7 — составные ETag завершённых загрузок. Прежние multipart-сессии продолжаются без CRC. У объектов из v1–v3 поле CRC остаётся пустым до новой записи с контрольной суммой.

Запустите новый сервер с восстановленной копией. Старый сервер сможет открыть исходный каталог. Запуск нового сервера прямо на исходном каталоге обновит его на месте. После переключения новые записи доступны только в v8. Старые бинарники не откроют такой каталог. Возврат на исходную копию потеряет все изменения после переключения. При обновлении старого каталога SQLite проверяет строки каталога под блокировкой записи. Длительность зависит от числа объектов.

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

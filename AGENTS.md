# OTA Firmware Server + UDP Device Monitor (otasyncer-server)

## Назначение

Python-проект: **хостинг прошивок** и **сбор телеметрии** ESP-устройств по UDP.
Входит в экосистему `EspModular-Core` и является **главным и единственным** репозиторием
сервера (корень — этот каталог, `D:\github\avr-fota\otasyncer-server`). Отдельные
клоны вне `EspModular-Core` не использовать и не синхронизировать.

- Устройства шлют UDP-broadcast с JSON-телеметрией (`DeviceInfo`, ключ записи — `mac`);
- Веб-интерфейс показывает онлайн-устройства, события и файлы прошивок;
- Устройства (OTA-клиент `src/module_otaclient` в прошивке) периодически запрашивают
  `/manifest.json` и автоматически применяют новые файлы `{env}-FIRMWARE-*` и
  `{env}-FILESYS-*`.

## Запуск

```bash
python -m pip install -r requirements.txt
python app.py
```

- Admin UI: `http://<host>:8080/` (главная), `/devices`, `/udp-settings`
- Manifest для устройств: `/manifest.json?target=<BUILD_ENV>&ver=<версия>`
- UDP: receive `40000`, transmit `40001`, ключевое слово по умолчанию `Ave_Omnissiah`

Настройки — в `config.json` (UDP, логирование, `backup`, `device_username` /
`device_password`); данные об устройствах — в `devices_db.json`
(пересоздаются автоматически); колонки таблицы — в `display_format.json`.
`firmware_dirs` указывает на каталоги с `.bin`-файлами прошивок (второй каталог
обычно `D:\github\avr-fota\proj_fwbins` — сюда PlatformIO складывает собранные
`{env}-FIRMWARE-*` / `{env}-FILESYS-*`).

## Архитектура (app.py, один файл)

| Компонент | Что делает |
|---|---|
| `DeviceInfo` (dataclass) | Модель устройства из UDP-пакета; служебные поля `lastSeen`, `isOnline`, `allowFsUpdate`, `allowFwUpdate`, `allowTargetProgUpdate` |
| `DeviceStorage` | Персистентное хранилище устройств (`devices_db.json`), потокобезопасно (`threading.Lock`) |
| `EventLog` | Кольцевой буфер последних событий (in-memory) |
| `SseManager` | Рассылка событий браузерам по Server-Sent Events (`/api/events`) |
| `UdpListener` | Фоновый поток: приём UDP-broadcast, разбор JSON, обновление устройств; probe/super-broadcast по кнопке |
| `manifest()` | Формирует `/manifest.json` под конкретное устройство с учётом его политики обновлений |
| `_backup_worker` / `_backup_one_device` | Фоновый последовательный бэкап конфигов и Lua-скриптов выбранных устройств |
| Утилиты прошивок | `scan_firmware_files`, парсинг имён `{env}-{FIRMWARE|FILESYS}-{MAJOR}.{MINOR}.{DATE}_{TIME}.{BUILD}.bin`, удаление старых версий |

Периодическая задача (раз в минуту) помечает устройства офлайн
(`device_timeout_minutes`) и удаляет давно не появлявшиеся (`device_cleanup_hours`).

## Политика обновлений (важно)

Сервер **сам решает**, может ли устройство обновляться. В таблице `/devices` у
каждого устройства есть чекбоксы **«Обновление ФС»** и **«Обновление прошивки»**
(checked = разрешено). Состояние хранится индивидуально для каждого устройства в
полях `allowFsUpdate` / `allowFwUpdate`. По умолчанию оба запрещены (галочки не
стоят): новое устройство не обновляется, пока администратор явно не разрешит.

Семантика манифеста:
- тип запрещён → файлы этого типа в манифесте отсутствуют;
- тип разрешён → ровно **один самый свежий** файл этого типа;
- оба запрещены → `{"files": [], "has_files": false}`.

Идентификация устройства в запросе манифеста:
- приоритет — query-параметр `mac` (прошивка пока его не шлёт, но сервер готов);
- иначе сопоставление по IP источника TCP-соединения против записей `devices_db.json`
  (`DeviceStorage.find_device_for_update`);
- устройство не найдено → «запрещено всё» (поведение по умолчанию: новые
  устройства не обновляются, пока администратор не разрешит).

Ограничения (без правки прошивки):
- если IP устройства сменился (DHCP) и запись не совпала, применяется «запрещено всё»;
- запись с явным разрешением обновлений **не удаляется** фоновой очисткой
  (`cleanup_old` сохраняет устройства, у которых `allowFsUpdate`/`allowFwUpdate`/
  `allowTargetProgUpdate` хотя бы один `True`) — иначе явное разрешение терялось бы
  при возврате устройства.

Управление политикой: `POST /api/device/<mac>/update-policy`
с частичным JSON `{"allowFwUpdate": bool, "allowFsUpdate": bool, "allowTargetProgUpdate": bool}`.
Третья галочка — **«Обновление целевого МК»**; при `true` устройству разрешена выдача
`/prog-manifest.json`.

## Хостинг целевых прошивок

Карточки проектов хранятся **по одной на файл** в `target_projects/`:
`<chip>-<project>.json` (поля `chip`, `project`, `version`, `paused`,
`auto_ingest{enabled,path}`, `files_meta`). `auto_ingest.path` — путь к конкретному
файлу (не папке). `files_meta[filename]` хранит `source_created`, `source_modified`
и `ingested_at` (ISO UTC) для каждого hosted-файла; в API карточек эти даты
отдаются вместе с файлом (для старых файлов без `files_meta`: даты исходника
пустые, `ingested_at` = mtime hosted-файла).
Рядом лежит лог `<chip>-<project>.log.json` с последними событиями устройства
(`downloaded`, `flashed` с `ok`/`error`), ограничение — 200 событий на карточку.
Пауза карточки (`POST /api/target-firmwares/pause` с `{"chip","project","paused"}`)
замораживает раздачу (`/prog-manifest.json` → `{"has_file": false}`) и автоподхват
(`target_ingest_once` пропускает карточку со статусом `error: "paused"`); ручная
загрузка/удаление файлов остаются доступными. В API карточек (`GET /api/target-firmwares`)
для каждой карточки отдаётся `latest_devices` — последнее событие каждого устройства
(группировка по `mac`, иначе `ip`) для самой свежей версии файла.
`config.json:target_projects` больше не используется; при первом запуске старый список
однократно переносится в файлы и удаляется из `config.json`.

Файлы прошивок лежат в первом `firmware_dirs` и имеют имя
`{chip}-{project}-{version}.{hex|bin}` (≤30 символов). Исходные файлы `.hex`,
`.bin` и `.binary` принимаются ручной загрузкой и автоподхватом; `.binary`
сохраняется и раздаётся как `.bin`. Версии числовые точечные,
автоинкремент последнего сегмента с сохранением ведущих нулей (`0.00` → `0.01`,
`1.0.09` → `1.0.10`); удаление файла не уменьшает счётчик. Ручная загрузка
и автоподхват используют общий `add_target_file`. Для ручной загрузки
`source_modified` берётся из `lastModified` браузера (form-поле `last_modified`),
`source_created` пустой, `ingested_at` — время приёма на сервере.

Имена: `chip` — `[A-Za-z0-9_]`, `project` — `[A-Za-z0-9_-]` (1..16 символов);
пробелы и прочие символы в UI-полях удаляются при вводе, API отклоняет их с ошибкой.

Переименование проекта (chip не меняется): `POST /api/target-firmwares/rename`
с `{"chip","project","new_project"}` переименовывает card/log JSON и все hosted-файлы
под `{chip}-{new_project}-{version}.{ext}`, обновляет `project`/`filename` в событиях
лога и `lastTargetProg` устройств. Одновременно сервер обновляет project на онлайн-устройствах
с `target` `*progclient`, у которых текущая пара совпадает со старой: `GET /project/save`
на устройстве, затем `/progclient/check` (если sync включён); результат — в `device_updates`.
Старое имя проекта больше не принимается: устройства должны использовать новое имя в настройках.

Удаление карточки — мягкое: `POST /api/target-firmwares/delete-card` перемещает
`card.json`, `log.json` и все hosted-файлы в
`deleted/<chip>-<project>__<YYYYMMDD_HHMMSS>/` (`firmware/` внутри). Ничего не стирается.

События от устройства принимает `POST /api/target-firmwares/report`
(`event=downloaded|flashed`, `mac`, `chip`, `project`, `version`, `filename`, `ok`, `error`).
`module_progclient` отправляет `downloaded` после успешной загрузки и проверки MD5,
`flashed` — после `prog_status=ok` или ошибки прошивки. Полный лог отдаётся по
`GET /target-firmwares/log/<chip>/<project>`. При приёме отчёта сервер обновляет у
найденного устройства (по MAC/IP) поле `lastTargetProg` (`event`, `chip`, `project`,
`version`, `filename`, `ok`, `error`, `timestamp`) в `devices_db.json`; в таблице
`/devices` оно отображается колонкой `Target Prog` (`lastTargetProg`, подмешивается в
`display_format.json` в памяти при загрузке, если её там нет).

Автоподхват (`target_ingest`) — daemon-поток: для включённых карточек следит за
конкретным файлом `auto_ingest.path` (`.hex/.bin/.binary`), сравнивает отпечаток
`(size, mtime_ns, created_ns)` (created: `st_birthtime`, иначе `st_ctime`; на Windows
это дата создания), ждёт стабильности отпечатка между двумя проверками и возраст
`mtime >= 2.0 s`, затем сравнивает MD5 с последней hosted-версией; совпадение — пропуск.
Путь-папка или неподдерживаемое расширение дают ошибку в статусе (`not a file`,
`unsupported file type`), отсутствующий файл — `file not found`. Сохранение настроек
(`POST /api/target-firmwares/ingest`) при включении требует существующий файл
`.hex/.bin/.binary` (иначе `400 file not found`), сбрасывает статус карточки, будит
поток немедленно (не ждёт `poll_interval_s`) и для уже устоявшегося файла
(`mtime >= 2.0 s`) заранее заполняет снимок, чтобы файл подхватился на первом же
проходе. Кнопка `POST /api/target-firmwares/pick-file` открывает системный диалог
выбора файла на машине сервера и возвращает путь (использует tkinter, как
`/browse-folder`). Страница `/target-firmwares` автосохраняет галочку
«Отслеживать файл» и автообновляет статусы (~2 с), сохраняя несохранённые поля.
Тесты: `tests/test_target_firmwares.py`.

Известные проблемы и результаты HIL (2026-12-15):
- **Устарело:** выбор самого свежего файла в папке (`_target_ingest_candidate`,
  приоритет `.bin` при равном `mtime`) заменён слежением за конкретным файлом.
- **Исправлено (клиент):** успешные `flashed`-события не приходили из-за клиентского дефекта
  (пустой `filename` в payload → `400`). После фикса `module_progclient` сервер принимает
  `flashed ok=true` с корректным `filename` (`200`).
- **Исправлено (клиент):** при безлимитных ретраях лог карточки (лимит 200 событий)
  забивался повторами `flashed ok=false`; клиент дедуплицирует отчёты и выдерживает паузу
  между попытками. HIL: за 25 с ровно одно событие на файл.
- HIL: 4 карточки (`Atmega328P/TestOlolo`, `STM32F103C8/F103Test`, `RP2040/PicoTest`,
  `STM32F411/F411Test`); проверены политика `allowTargetProgUpdate`, манифест, приём
  `downloaded`, auto_ingest (стабильность/MD5-дедупликация), лог; `pytest tests` — 15 PASS.
  Негативные/CRUD-сценарии HIL остановлены до завершения (см. Desktop
  `avr-fota - что осталось.md`).

## Версионные бэкапы (snapshots)

Нужна прошивка с `core_fs` (`/fs/info`, `api == 1`). Старые прошивки без него и
старая раскладка `backups/<device>/` **не поддерживаются** (прототип, обратной
совместимости нет).

В таблице `/devices` выделить устройства и нажать **Backup Selected**. Сервер
последовательно читает `/system/version`, `/fs/info`, один `/fs/list` и качает
только файлы из `backup.include_patterns` через `/fs/download`:

- `config_*.json`, `secret.json`, `macros/*.lua`, `avrisp.json`;
  на ESP32 (прошивки с защищённым хранилищем `IDS2`) `/secret.json` отсутствует —
  логин/пароль, `secq`/`seca` и Wi-Fi слот 0 в снимок не попадают (они в разделе `sysid`
  и переживают обновление FS/прошивки). ESP8266 по-прежнему сохраняет auth в `secret.json`;
- исключаются `_version_fs.json`, `*_cfg.json`, HTML/JS/CSS/шрифты/картинки;
- SHA-256 считается на сервере; на ESP нет архивации/хеширования.

Каждый бэкап — новая папка:
`backups/<devicename>_<serial>__<mac6>/<YYYYMMDD_HHMMSS>_<kind>/` (+ `meta.json`,
`schema=2`, `kind=manual|fs_update`). Файлы хранятся как есть, без ZIP.
Retention: `backup.keep_manual`, `fs_update.keep_snapshots`.

Управление: страница `/backups` (+ API):
`GET /api/backups`, `GET /api/backups/<id>`, `GET /api/backups/<id>/file?path=`,
`DELETE /api/backups/<id>`, `POST /api/backups/delete`, `POST /api/backups/<id>/restore`,
`GET /api/backups/restore/status`.

FS-обновление с сохранением настроек: `POST /api/devices/fs-update`
(`{"macs":[...]}`) — snapshot → `allowFsUpdate=true/allowFwUpdate=false` →
`/otaclient/test` (только `-FILESYS-`) + `/otaclient/update` → ожидание нового
`versionfs` → `/fs/upload` restore → restart → возврат политик.
Статус: `GET /api/devices/fs-update/status`; shortcut restore —
`POST /api/devices/fs-restore`.

Нагрузка: backup = 3 + N запросов, restore (size-verify) = 1 + N + 1; без
пофайловых re-download (`backup.restore_verify=size`), `hash` — опционально.

Настройки: `device_http_port`, `backup` (`dir`, `timeout_s`, `upload_timeout_s`,
`inter_request_delay_ms`, `max_file_bytes`, `keep_manual`, `restore_verify`,
`include_patterns`, `exclude_patterns`, `extra_config_files`), `fs_update`
(`keep_snapshots`, `reconnect_timeout_s`, `status_poll_s`, `restart_after_restore`).
`device_username`/`device_password` — HTTP Basic.

Тесты: `tests/smoke_test.py` / `python -m pytest tests -q` (fake-device);
реальное устройство — только `192.168.88.134` / MAC `58:2A:BD:61:89:A8`.

## Ключевые HTTP-эндпоинты

- `GET /manifest.json` — манифест для OTA-клиента (см. выше)
- `GET /prog-manifest.json?chip=&project=&ver=&mac=` — манифест целевой прошивки для
  `module_progclient` (проверяет `allowTargetProgUpdate`)
- `GET /firmware/<filename>` — скачивание бинарника
- `POST /upload`, `POST /delete/<filename>` — загрузка/удаление файлов прошивок
- `GET /target-firmwares` + `/api/target-firmwares/*` — карточки `(chip, project)`,
  загрузка `.hex/.bin/.binary` (`.binary` → `.bin`), версии, даты файлов, автоподхват и лог устройства
- `POST /api/target-firmwares/report` — событие `downloaded`/`flashed` от `module_progclient`
  (обновляет `lastTargetProg` устройства)
- `POST /api/target-firmwares/pick-file` — системный выбор файла прошивки на машине
  сервера (возвращает `{"success": true, "path": "..."}`)
- `POST /api/target-firmwares/pause` — пауза/возобновление карточки (`{"chip","project","paused"}`)
- `POST /api/target-firmwares/rename` — переименовать проект карточки (`{"chip","project","new_project"}`)
- `POST /api/target-firmwares/delete-card` — мягко переместить карточку и файлы в `deleted/`
- `GET /target-firmwares/log/<chip>/<project>` — полный JSON-лог карточки
- `GET/POST /api/devices`, `GET /api/device/<mac>`, `POST /api/device/<mac>/update-policy`
  (поля `allowFwUpdate`, `allowFsUpdate`, `allowTargetProgUpdate`)
- `POST /api/devices/backup`, `GET /api/devices/backup/status` — versioned-снимки
- `GET /api/backups` (+ `/<id>`, `/<id>/file`, `/<id>/restore`, delete), `/backups`
- `POST /api/devices/fs-update`, `GET /api/devices/fs-update/status`, `POST /api/devices/fs-restore`
- `POST /api/devices/clear` — очистить список устройств (сбрасывает и политики)
- `GET /api/events` (SSE), `GET /api/events/log`
- `POST /api/udp/probe` — broadcast-запрос к устройствам
- `GET/POST /api/display/format`, `GET/POST /api/udp/config`, `POST /config/dirs`

## Конвенции

- Код — Python + Flask (WSGI, один файл `app.py`), комментарии на русском.
- Веб-интерфейс: шаблоны Jinja2 в `templates/`, стили в `static/`.
- Конфиг/БД/формат — JSON-файлы рядом с `app.py`, секретов в репозиторий не класть.
- Изменения коммитить только в этот репозиторий (`D:\github\avr-fota\otasyncer-server`), а не в `EspModular-Core`.
- Проверка перед коммитом:
  ```bash
  python -m py_compile app.py
  ```
  Ручная проверка манифеста:
  `Invoke-WebRequest "http://127.0.0.1:8080/manifest.json?target=<env>"`.

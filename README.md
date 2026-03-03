## Система автоматической блокировки по логам и странам

Этот репозиторий содержит набор Bash‑скриптов для автоматической защиты сервера на iptables/ipset:

- **`auto-block-setup.sh`** — установщик и обновлятор всей системы.
- **`auto-block-suspicious.sh`** — анализ access‑логов веб‑сервера и автоблокировка подозрительных IP.
- **`crowdsec-install.sh`** — универсальный установщик CrowdSec + firewall‑bouncer.

Ниже — подробное описание работы каждого скрипта и всей системы в целом.

---

## Общая архитектура

- **Базовая идея**: все подозрительные адреса попадают в ipset‑набор `blocked_ips`, который завязан на одно правило iptables:
  - входящий трафик с IP из `blocked_ips` сразу дропается (`DROP`).
- **Краткосрочные блокировки**:
  - IP блокируется **на 2 часа** (таймаут ipset, по умолчанию 7200 секунд).
  - по истечении времени запись из `blocked_ips` удаляется автоматически (или раньше — вручную/через белый список).
- **Компонентный подход**:
  - **`suspicious`** — автоблокировка по логам веб‑сервера;
  - **`country`** — блокировка по странам (ipset‑наборы с CIDR‑сетями);
  - **`crowdsec`** — интеграция с CrowdSec (IDS + firewall‑bouncer).
- **Директория состояния**: `/var/lib/auto-block`
  - файлы‑флаги включения компонентов, конфиги стран, белый список, выбранный профиль CMS и др.;
  - основной лог системы: `/var/log/auto-block.log`.

Все скрипты рассчитаны на запуск **от root**.

---

## `auto-block-setup.sh` — установка и обновление системы

### Что делает установщик

- Проверяет права (`root`) и версию самого установщика (`VERSION="2.3.0"`).
- Определяет веб‑сервер и основной access‑лог:
  - nginx (в т.ч. BitrixVM) → `/var/log/nginx/default_access.log` или `/var/log/nginx/access.log`;
  - apache → `/var/log/httpd/access_log`;
  - при отсутствии автообнаружения — спрашивает путь вручную.
- Позволяет **переопределить лог** (например, конкретный vhost) — выбранный путь сохраняется в:
  - `/var/lib/auto-block/access_log`.
- Спрашивает **тип сайта / CMS**:
  - `WordPress`, `Bitrix`, `generic` (по умолчанию);
  - профиль сохраняется в `/var/lib/auto-block/profile` и влияет на поведение анализатора логов.

### Настройка ipset и iptables

- Создаёт (если ещё нет) ipset‑набор:
  - `blocked_ips` с типом `hash:ip` и таймаутом **7200 секунд**.
- Добавляет в iptables правило:
  - `-I INPUT -m set --match-set blocked_ips src -j DROP`
  - правило вставляется **в начало цепочки INPUT**, чтобы избежать ошибок с индексами и обеспечить приоритет.
- Сохраняет правила iptables:
  - через `netfilter-persistent save`, либо
  - в `/etc/iptables/rules.v4`, либо
  - в `/etc/sysconfig/iptables` (в зависимости от дистрибутива).

### Установка основного скрипта анализа логов

- Копирует `auto-block-suspicious.sh` в:
  - `/usr/local/bin/auto-block-suspicious.sh`,
  - делает его исполняемым.
- При обновлении:
  - определяет установленную версию по строке `VERSION=`,
  - создаёт бэкап старой версии: `auto-block-suspicious.sh.backup.YYYYMMDD_HHMMSS`.

### Директория состояния и флаги компонентов

Создаётся дерево:

- `STATE_DIR="/var/lib/auto-block"`
- `COMPONENTS_DIR="$STATE_DIR/components"`

Создаются и включаются по умолчанию:

- `STATE_DIR/enabled` — legacy‑флаг старых версий (сигнал «suspicious включён»).
- `COMPONENTS_DIR/suspicious.enabled` — флаг компонента автоблокировки по логам.
- `COMPONENTS_DIR/country.enabled` — флаг блокировки по странам.
- `STATE_DIR/whitelist.txt` — **белый список IP** (один IP в строке).
- `STATE_DIR/profile` — выбранный профиль CMS.
- (при необходимости) `STATE_DIR/access_log` — путь к кастомному access‑логу.

Основной лог:

- `/var/log/auto-block.log` (права `644`).

### Архив зон стран (`all-zones.tar.gz`)

- Скачивает архив **всех зон стран** с `ipdeny.com`:
  - `https://www.ipdeny.com/ipblocks/data/countries/all-zones.tar.gz`.
- Распаковывает его в:
  - `ZONES_DIR="/var/lib/auto-block/all-zones"`;
  - файлы формата `xx.zone` (где `xx` — код страны).
- В случае ошибок скачивания:
  - пишет предупреждение, но основная система продолжает работать;
  - позже можно обновить руками: `auto-block-country.sh fetch-zones`.

### Cron‑задачи

Создаётся 2 задания cron (для текущего пользователя root):

- **Анализ логов (suspicious)**:
  - каждые **5 минут**:
  - `*/5 * * * * /usr/local/bin/auto-block-suspicious.sh >> /var/log/auto-block-cron.log 2>&1`.
- **Блокировка по странам (country)**:
  - каждые **6 часов**:
  - `0 */6 * * * /usr/local/bin/auto-block-country.sh update >> /var/log/country-block.log 2>&1`.

При этом скрипт:

- сначала удаляет старые записи для соответствующих задач (по имени скрипта),
- затем добавляет новые записи с актуальными командами.

### Вспомогательные скрипты, создаваемые установщиком

#### `auto-block-stats.sh`

Расположение: `/usr/local/bin/auto-block-stats.sh`.

Функционал:

- Печатает детальную статистику:
  - блокировки по странам (ipset‑наборы, привязанные к iptables INPUT);
  - состояние и содержимое `blocked_ips`;
  - общую статистику iptables по пакетам/байтам;
  - состояние компонентов `suspicious`, `country`, `crowdsec`;
  - содержимое белого списка `/var/lib/auto-block/whitelist.txt`;
  - последние блокировки из `/var/log/auto-block.log`.

#### `auto-block-control.sh`

Расположение: `/usr/local/bin/auto-block-control.sh`.

Это основной **скрипт управления модулями** и белым списком.

- **Флаги и конфиги**:
  - `STATE_DIR="/var/lib/auto-block"`;
  - `COMPONENTS_DIR="$STATE_DIR/components"`;
  - `LEGACY_STATE_FILE="$STATE_DIR/enabled"`;
  - `SUSPICIOUS_STATE_FILE="$COMPONENTS_DIR/suspicious.enabled"`;
  - `COUNTRY_STATE_FILE="$COMPONENTS_DIR/country.enabled"`;
  - `CROWDSEC_STATE_FILE="$COMPONENTS_DIR/crowdsec.enabled"`;
  - `COUNTRY_CONFIG_FILE="$STATE_DIR/country-block.conf"` — список стран;
  - `WHITELIST_FILE="$STATE_DIR/whitelist.txt"`.

Основные команды:

- **`suspicious-enable` / `suspicious-disable`**:
  - включение/выключение компонента автoблокировки по логам;
  - создаёт/удаляет флаги `suspicious.enabled` и `enabled`;
  - при включении добавляет правило iptables для `blocked_ips` (если его нет);
  - при отключении:
    - удаляет все правила iptables с `blocked_ips`,
    - очищает ipset‑набор `blocked_ips` (удаляются все временные блокировки).
- **`country-enable` / `country-disable`**:
  - включает/отключает блокировку по странам;
  - включает — пробегается по `country-block.conf` и добавляет соответствующие правила iptables;
  - отключает — удаляет все правила iptables для перечисленных наборов стран.
- **`crowdsec-enable` / `crowdsec-disable`**:
  - управляет сервисами `crowdsec` и `crowdsec-firewall-bouncer`;
  - включает/выключает флаг `crowdsec.enabled`;
  - выполняет `systemctl enable/disable` и `start/stop` нужных сервисов.
- **`enable-all` / `disable-all`**:
  - массовое включение/отключение всех модулей (`suspicious`, `country`, `crowdsec`).
- **`status`**:
  - печатает текущий статус модулей, crontab и белого списка.
- **Управление белым списком**:
  - `whitelist-add IP` — добавить IP:
    - простая проверка формата IPv4;
    - IP добавляется в `whitelist.txt`;
    - если IP уже был заблокирован в `blocked_ips`, он **сразу удаляется** из набора;
  - `whitelist-remove IP` — удалить IP из белого списка;
  - `whitelist-list` — показать список всех IP в белом списке.

Все действия сопровождаются сохранением iptables (через `persist_iptables_rules`, если это уместно).

#### `auto-block-country.sh`

Расположение: `/usr/local/bin/auto-block-country.sh`.

Назначение:

- управление локальной блокировкой по странам на основе **одного архива all‑zones**.

Основные переменные:

- `STATE_DIR="/var/lib/auto-block"`;
- `COMPONENTS_DIR="$STATE_DIR/components"`;
- `ZONES_DIR="$STATE_DIR/all-zones"` — локальные `.zone`‑файлы;
- `ALL_ZONES_URL="https://www.ipdeny.com/ipblocks/data/countries/all-zones.tar.gz"`;
- `COUNTRY_STATE_FILE="$COMPONENTS_DIR/country.enabled"` — флаг модуля country;
- `CONFIG_FILE="$STATE_DIR/country-block.conf"` — список стран (`name:code`);
- `LOG_FILE="/var/log/country-block.log"`.

Режимы работы:

- **Интерактивное меню** (без аргументов):
  - просмотр текущего списка стран (`list_countries`);
  - добавление страны (из списка доступных зон или вручную);
  - удаление страны;
  - обновление архива зон и применение блокировок;
  - только скачивание архива (`fetch-zones`).
- **`update`** (используется cron’ом):
  - при включённом модуле `country`:
    - скачивает/обновляет архив зон (`fetch_zones`);
    - для каждой страны из `country-block.conf`:
      - формирует временный ipset‑набор `<name>_temp` из соответствующего `code.zone`;
      - проверяет, что набор не пустой;
      - либо **swap’ит** в существующий `<name>`, либо переименовывает `*_temp` в `<name>`;
      - сохраняет набор в `/etc/ipset.<name>` (по возможности);
      - добавляет (если ещё нет) правило iptables:
        - `-I INPUT 3 -m set --match-set <name> src -j DROP`
        - позиция `3` выбрана так, чтобы не ломать верхние важные правила (ESTABLISHED, whitelist).
    - сохраняет iptables.
- **`fetch-zones`**:
  - только скачивает и распаковывает архив `all-zones.tar.gz` в `ZONES_DIR`.

Формат `country-block.conf`:

- строки вида `name:code`, например:

```text
china:cn
brazil:br
```

где:

- `name` — имя ipset‑набора (как будет называться набор и использоваться в iptables);
- `code` — двухбуквенный код страны (соответствует файлу `<code>.zone` в `all-zones`).

---

## `auto-block-suspicious.sh` — анализ логов и блокировка по паттернам

Версия скрипта: `VERSION="2.2.1"`.

### Основные задачи

- Автоматически анализирует access‑логи веб‑сервера (nginx/Apache, включая BitrixVM‑формат).
- Находит IP, которые делают **подозрительные запросы**, явно похожие на поиск уязвимостей.
- Добавляет такие IP в ipset‑набор `blocked_ips` **на 2 часа**.
- **НЕ блокирует**:
  - легитимных поисковых роботов и мониторинг;
  - IP из белого списка `/var/lib/auto-block/whitelist.txt`.

### Определение файла логов и формата

При старте:

1. Если есть файл `STATE_DIR/access_log` — берёт путь оттуда и:
   - если путь содержит `httpd` → `LOG_FORMAT="apache"`;
   - иначе → `LOG_FORMAT="nginx"`.
2. Иначе пытается автоматически определить:
   - существование `/var/log/nginx/default_access.log` или `/var/log/nginx/access.log`;
   - `/var/log/httpd/access_log`.
3. Если сервисы nginx/httpd активны, но основной файл не найден, выбирает их стандартные логи.

Профиль CMS читается из `STATE_DIR/profile` (`wordpress|bitrix|generic`), по умолчанию — `generic`.

### Белый список и боты

- **Белый список IP** (`is_whitelisted_ip`):
  - файл: `/var/lib/auto-block/whitelist.txt`;
  - точное совпадение IP (одна строка — один IP);
  - IP из белого списка **никогда не блокируются**, даже при множестве подозрительных запросов.
- **Белый список User‑Agent’ов**:
  - массив `WHITELIST_USER_AGENTS` включает Googlebot, Bing, Yandex, Ahrefs, Semrush и множество других роботов и мониторингов;
  - если User‑Agent попал в белый список, IP не попадает в итоговый список на блокировку.

### Подозрительные паттерны

Скрипт **целево ищет только откровенно вредоносные/подозрительные запросы**, например:

- backdoor‑файлы: `wso.php`, `shell.php`, `cmd.php`, `c99.php`, `r57.php`, `tmb/wso.php`, `1.php`, `b.php`, `test.php` и др.;
- доступ к конфигурационным и чувствительным файлам: `.env`, `.git`, `.svn`, `config.php`, `settings.php`, `/etc/passwd` и пр.;
- SQL‑инъекции в URL: `union select`, `concat(`, `char(`, `0x...` и т.п.;
- попытки выполнения команд: `cmd=`, `exec=`, `system(`, доступ к `/bin/bash`, `/usr/bin`;
- сканеры и панельки: `phpMyAdmin`, `adminer`, `cgi-bin`, `.cgi`;
- path traversal: `../`, `../../`, `etc/passwd`, `proc/self`, в т.ч. с базовой URL‑декодировкой `%2e`, `%2f`, `%5c`;
- WordPress‑специфические точки входа:
  - `xmlrpc.php`, `wp-cron.php`, `/wp-json/`, `admin-ajax.php`, `wp-config.php`:
    - для профиля `wordpress` такие запросы учитываются как **мягкие** (bruteforce/скан), но не считаются «жёсткими»;
    - для других профилей — считаются «жёсткими» подозрительными;
  - `wp-login.php`, `/wp-admin`:
    - для профиля `bitrix` рассматриваются как жёсткие подозрительные (на Bitrix‑сайтах это почти всегда скан/бот);
    - для профиля `wordpress` **не** используются как триггер блокировки, чтобы не ловить легитимные логины.

### Пороговые значения

- `MIN_SUSPICIOUS_REQUESTS=3` — минимум «жёстких» подозрительных запросов с IP.
- `WP_SOFT_THRESHOLD=20` — количество «мягких» WP‑паттернов (xmlrpc/wp-cron и т.п.) для блокировки IP в профиле `wordpress`.
- Временное окно (`TIME_WINDOW`) сейчас не используется в вычислениях (код ориентируется на последние строки логов).

Условие блокировки IP:

- либо `hard_hits >= MIN_SUSPICIOUS_REQUESTS`,
- либо (для профиля `wordpress`) `soft_hits >= WP_SOFT_THRESHOLD`.

### Парсинг логов

Функция `analyze_logs_fast`:

- собирает список лог‑файлов через `get_log_files`:
  - текущий лог (access.log или default_access.log),
  - возможно — один свежий несжатый лог с датой,
  - до двух последних `.gz`‑архивов;
- читает хвост (до 50 000 строк) из каждого файла (в т.ч. через `zcat`/`gunzip` для `.gz`);
- использует **один awk‑проход**:
  - извлекает IP;
  - находит URL запроса (метод + путь);
  - выдёргивает User‑Agent (поддержка форматов nginx, Apache, BitrixVM);
  - декодирует часть URL (против обхода с `%2e`, `%2f`, `%5c`);
  - проверяет URL по спискам паттернов (жёстких и мягких);
  - накапливает счётчики `suspicious[ip]` и `wp_suspicious[ip]`, а также пример URL и User‑Agent.

После awk:

- формируется временный список вида:
  - `IP|suspicious:N|url:/пример|ua:UserAgent`;
- для каждого IP:
  - отбрасываются записи с белым User‑Agent;
  - IP + число срабатываний попадают во второй временный файл для блокировки.

### Блокировка IP (`block_ip`)

- Проверяет:
  - IP не в белом списке;
  - IP не является типичным сетевым/broadcast‑адресом (`.0` или `.255`, кроме `127.*`);
  - IP ещё не находится в наборе `blocked_ips`.
- Добавляет IP в ipset:
  - `ipset add blocked_ips <ip>`;
  - при ошибке «already added / element is in set» — тихо пропускает.
- Логирует успешную блокировку в `/var/log/auto-block.log` с указанием причины (количество срабатываний).
- Запускает фоновый таймер:
  - `sleep $BLOCK_DURATION` (2 часа), затем `ipset del blocked_ips <ip>`;
  - после удаления пишет в лог сообщение о разблокировке.

### Инициализация и включение модуля

Функция `init_ipset`:

- создаёт набор `blocked_ips`, если его ещё нет (тип `hash:ip timeout 7200`);
- проверяет таймаут набора;
- если модуль `suspicious` включён (файлы‑флаги присутствуют):
  - добавляет в iptables правило:
    - `-I INPUT -m set --match-set blocked_ips src -j DROP`;
  - сохраняет iptables (см. выше).

Функция `is_suspicious_enabled`:

- модуль считается включённым, если:
  - существует файл `COMPONENTS_DIR/suspicious.enabled`, или
  - (для обратной совместимости) нет директории `components`, но есть `STATE_DIR/enabled`.

### Поведение `main()`

- Проверка прав `root`.
- Проверка доступности директории и файла логов (с попыткой автообнаружения).
- Логирование используемого лог‑файла и формата.
- Проверка, включён ли модуль `suspicious`:
  - если **отключён** — только пишет предупреждение в лог и **выходит без анализа**.
- Инициализирует ipset/iptables (`init_ipset`).
- Запускает анализ (`analyze_logs_fast`).

Таким образом:

- cron каждые 5 минут вызывает `auto-block-suspicious.sh`;
- скрипт **ничего не делает**, если компонент `suspicious` выключен через `auto-block-control.sh`.

---

## `crowdsec-install.sh` — установка CrowdSec + firewall‑bouncer

Версия: `VERSION="1.0.2"`.

### Назначение

- Устанавливает **CrowdSec Security Engine** и **firewall‑bouncer** на широкий набор дистрибутивов:
  - Ubuntu/Debian;
  - CentOS/RHEL 7–9, AlmaLinux, Rocky.
- Настраивает минимальный whitelist, коллекции, сервисы systemd.
- По желанию — подключает агент к центральному LAPI (консоль/централизованный сервер).
- Помечает компонент `crowdsec` как включённый в директории `/var/lib/auto-block/components`.

### Поддерживаемые опции

Синтаксис:

```bash
bash crowdsec-install.sh [--lapi-url URL] [--lapi-key KEY] [--collections "list"] [--name NAME]
```

- **`--lapi-url`** — URL центрального LAPI (например, консоль CrowdSec).
- **`--lapi-key`** — ключ для аутентификации к LAPI.
- **`--collections`** — список коллекций для установки (по умолчанию: `nginx sshd linux`).
- **`--name`** — имя машины при регистрации в LAPI (если не указано, используется `hostname`).

### Ключевые шаги установки

1. Проверка прав `root`.
2. Определение ОС по `/etc/os-release`.
3. Установка зависимостей:
   - `curl`, `gnupg`, `apt-transport-https`, `ipset`, `iptables` (Debian/Ubuntu);
   - `curl`, `ipset`, `iptables`, `yum-utils` (RHEL‑семейство).
4. Подключение репозитория CrowdSec:
   - Debian/Ubuntu: `curl -s https://install.crowdsec.net | bash`;
   - RHEL‑семейство: создаётся `/etc/yum.repos.d/crowdsec.repo`.
5. Проверка наличия пакета `crowdsec` в репозиториях.
6. Установка:
   - `crowdsec`;
   - `crowdsec-firewall-bouncer-iptables`.
7. Настройка **локального whitelist’а**:
   - создаётся `/etc/crowdsec/parsers/s02-enrich/my-whitelists.yaml` с CIDR `127.0.0.1/32`;
   - устанавливается коллекция `crowdsecurity/whitelists`.
8. Установка коллекций (из `INSTALL_COLLECTIONS`).
9. Если заданы `--lapi-url` и `--lapi-key`:
   - обновляет `config.yaml` (параметр `url:`);
   - создаёт `/etc/crowdsec/local_api_credentials.yaml` с `url`, `login`, `password`;
   - регистрирует машину через `cscli machines add`.
10. Запуск и проверка сервисов:
    - `systemctl restart/enable crowdsec`;
    - `systemctl restart/enable crowdsec-firewall-bouncer` (если доступен);
    - печать списка машин, bouncers и коллекций через `cscli`.
11. Создание флага компонента CrowdSec:
    - файл `COMPONENTS_DIR/crowdsec.enabled` в `/var/lib/auto-block/components`.

Все шаги сопровождаются подробным цветным логированием (`[INFO]`, `[WARN]`, `[ERROR]`).

---

## Краткое резюме работы всей системы

- **`auto-block-setup.sh`**:
  - устанавливает/обновляет скрипты, настраивает ipset и iptables, cron, логи и директории;
  - создаёт вспомогательные скрипты управления и статистики.
- **`auto-block-suspicious.sh`**:
  - каждые 5 минут анализирует логи веб‑сервера;
  - блокирует **только** IP, явно пытающиеся найти уязвимости (по набору паттернов в URL);
  - уважает белый список IP и User‑Agent’ов (поисковики, мониторинги);
  - блокирует на 2 часа через ipset `blocked_ips`.
- **`auto-block-country.sh`**:
  - использует локальный архив `all-zones.tar.gz` и конфиг стран;
  - создаёт и обновляет ipset‑наборы стран и соответствующие правила iptables.
- **`auto-block-control.sh`**:
  - включает/отключает модули `suspicious`, `country`, `crowdsec`;
  - управляет белым списком IP;
  - показывает статус модулей и cron‑задач.
- **`crowdsec-install.sh`**:
  - устанавливает CrowdSec и firewall‑bouncer;
  - по желанию подключает к центральному LAPI и помечает компонент как активный.

В итоге сервер получает **многослойную защиту**:

- по логам веб‑сервера (точечные IP, ищущие уязвимости),
- по странам (крупные диапазоны IP),
- и (опционально) по решениям CrowdSec.


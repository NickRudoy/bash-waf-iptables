#!/bin/bash
###############################################################################
# Скрипт установки и настройки автоматической блокировки подозрительных IP
# Поддерживает обновление уже установленных скриптов
###############################################################################

set -e

VERSION="2.3.0"
STATE_DIR="/var/lib/auto-block"
COMPONENTS_DIR="$STATE_DIR/components"
ZONES_DIR="$STATE_DIR/all-zones"
ALL_ZONES_URL="https://www.ipdeny.com/ipblocks/data/countries/all-zones.tar.gz"
# Директория, откуда запущен установщик (для вызова crowdsec-install.sh)
INSTALLER_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" && pwd)"
# Если пользователь укажет свой access_log, сохраним путь сюда и позже запишем в STATE_DIR
CUSTOM_ACCESS_LOG=""

echo "=== Установка/Обновление системы автоматической блокировки v$VERSION ==="

# Проверка прав root
if [ "$EUID" -ne 0 ]; then
    echo "Ошибка: скрипт должен запускаться от root"
    exit 1
fi

# Кросс-платформенное сохранение правил iptables
persist_iptables_rules() {
    if command -v netfilter-persistent >/dev/null 2>&1; then
        if netfilter-persistent save >/dev/null 2>&1; then
            return 0
        fi
    fi

    if [ -d "/etc/iptables" ]; then
        mkdir -p /etc/iptables 2>/dev/null || true
        if iptables-save > /etc/iptables/rules.v4 2>/dev/null; then
            return 0
        fi
    fi

    if iptables-save > /etc/sysconfig/iptables 2>/dev/null; then
        return 0
    fi

    echo "   ⚠ Не удалось сохранить правила iptables (до перезагрузки они активны)"
    return 1
}

# Проверяем, установлен ли уже скрипт
SCRIPT_DIR="/usr/local/bin"
SCRIPT_NAME="auto-block-suspicious.sh"
INSTALLED_SCRIPT="$SCRIPT_DIR/$SCRIPT_NAME"
IS_UPDATE=0

if [ -f "$INSTALLED_SCRIPT" ]; then
    # Проверяем версию установленного скрипта
    INSTALLED_VERSION=$(grep "^VERSION=" "$INSTALLED_SCRIPT" 2>/dev/null | cut -d'"' -f2 || echo "unknown")
    echo ""
    echo "Обнаружена установленная версия: $INSTALLED_VERSION"
    echo "Новая версия: $VERSION"
    
    if [ "$INSTALLED_VERSION" != "$VERSION" ]; then
        IS_UPDATE=1
        echo "→ Будет выполнено ОБНОВЛЕНИЕ"
        
        # Создаём бэкап старой версии
        BACKUP_FILE="$INSTALLED_SCRIPT.backup.$(date +%Y%m%d_%H%M%S)"
        cp "$INSTALLED_SCRIPT" "$BACKUP_FILE"
        echo "→ Создан бэкап: $BACKUP_FILE"
    else
        echo "→ Версии совпадают. Переустановка..."
        IS_UPDATE=1
    fi
else
    echo "→ Выполняется НОВАЯ установка"
fi

# Определяем веб-сервер
if systemctl is-active --quiet nginx; then
    WEB_SERVER="nginx"
    # Проверяем BitrixVM формат (приоритет)
    if [ -f "/var/log/nginx/default_access.log" ]; then
        ACCESS_LOG="/var/log/nginx/default_access.log"
    else
        ACCESS_LOG="/var/log/nginx/access.log"
    fi
elif systemctl is-active --quiet httpd; then
    WEB_SERVER="apache"
    ACCESS_LOG="/var/log/httpd/access_log"
else
    # Проверяем наличие файлов логов
    if [ -f "/var/log/nginx/default_access.log" ]; then
        WEB_SERVER="nginx"
        ACCESS_LOG="/var/log/nginx/default_access.log"
        echo "Обнаружен файл лога Nginx (BitrixVM формат)"
    elif [ -f "/var/log/nginx/access.log" ]; then
        WEB_SERVER="nginx"
        ACCESS_LOG="/var/log/nginx/access.log"
        echo "Обнаружен файл лога Nginx"
    elif [ -f "/var/log/httpd/access_log" ]; then
        WEB_SERVER="apache"
        ACCESS_LOG="/var/log/httpd/access_log"
        echo "Обнаружен файл лога Apache"
    else
        echo "Внимание: не найден активный веб-сервер (Apache/Nginx)"
        read -p "Введите путь к access_log: " ACCESS_LOG
        if [ -f "$ACCESS_LOG" ]; then
            if echo "$ACCESS_LOG" | grep -q nginx; then
                WEB_SERVER="nginx"
            else
                WEB_SERVER="apache"
            fi
        fi
    fi
fi

echo "Веб-сервер: $WEB_SERVER"
echo "Лог-файл по умолчанию: $ACCESS_LOG"

# Даём возможность указать конкретный лог-файл (например, лог нужного vhost)
echo ""
read -p "Хотите указать другой access_log для анализа? [y/N]: " ACCESS_CHOICE
if [[ "$ACCESS_CHOICE" =~ ^[Yy]$ ]]; then
    read -p "Введите полный путь к access_log: " CUSTOM_ACCESS_LOG
    if [ -f "$CUSTOM_ACCESS_LOG" ]; then
        ACCESS_LOG="$CUSTOM_ACCESS_LOG"
        echo "Будет использован лог-файл: $ACCESS_LOG"
    else
        echo "⚠ Файл $CUSTOM_ACCESS_LOG не найден, остаёмся на $ACCESS_LOG"
        CUSTOM_ACCESS_LOG=""
    fi
fi

# Выбор профиля сайта / CMS
echo ""
echo "Выберите тип сайта для оптимизации правил:"
echo "  1) WordPress (особый режим для wp-login/wp-admin/xmlrpc)"
echo "  2) Bitrix / 1C‑Bitrix"
echo "  3) Другое / смешанный (по умолчанию)"
read -p "Ваш выбор [3]: " PROFILE_CHOICE

case "$PROFILE_CHOICE" in
    1)
        CMS_PROFILE="wordpress"
        ;;
    2)
        CMS_PROFILE="bitrix"
        ;;
    *)
        CMS_PROFILE="generic"
        ;;
esac

echo "Профиль сайта: $CMS_PROFILE"

# 1. Создаём ipset набор для блокировки
echo ""
echo "1. Создание ipset набора..."
if ipset list blocked_ips >/dev/null 2>&1; then
    echo "   Набор blocked_ips уже существует"
else
    ipset create blocked_ips hash:ip timeout 7200
    echo "   ✓ Создан набор blocked_ips с таймаутом 2 часа"
fi

# 2. Добавляем правило iptables
echo ""
echo "2. Настройка iptables..."
if iptables -C INPUT -m set --match-set blocked_ips src -j DROP 2>/dev/null; then
    echo "   Правило iptables уже существует"
else
    # Вставляем правило в начало цепочки (без указания номера, чтобы избежать ошибок
    # вида \"Index of insertion too big\" на системах с небольшим количеством правил)
    iptables -I INPUT -m set --match-set blocked_ips src -j DROP
    persist_iptables_rules || true
    echo "   ✓ Добавлено правило блокировки"
fi

# 3. Копируем/Обновляем скрипт анализа
echo ""
if [ $IS_UPDATE -eq 1 ]; then
    echo "3. Обновление скрипта анализа..."
else
    echo "3. Установка скрипта анализа..."
fi

# Проверяем, существует ли исходный файл
if [ ! -f "auto-block-suspicious.sh" ]; then
    echo "   Ошибка: файл auto-block-suspicious.sh не найден в текущей директории"
    echo "   Попытка найти в стандартных местах..."
    
    # Ищем в /root
    if [ -f "/root/auto-block-suspicious.sh" ]; then
        cp /root/auto-block-suspicious.sh "$SCRIPT_DIR/$SCRIPT_NAME"
    elif [ -f "/root/trub-prom/auto-block-suspicious.sh" ]; then
        cp /root/trub-prom/auto-block-suspicious.sh "$SCRIPT_DIR/$SCRIPT_NAME"
    else
        echo "   Критическая ошибка: не удалось найти auto-block-suspicious.sh"
        exit 1
    fi
else
    cp auto-block-suspicious.sh "$SCRIPT_DIR/$SCRIPT_NAME"
fi

chmod +x "$SCRIPT_DIR/$SCRIPT_NAME"

if [ $IS_UPDATE -eq 1 ]; then
    echo "   ✓ Скрипт обновлён: $SCRIPT_DIR/$SCRIPT_NAME (версия $VERSION)"
else
    echo "   ✓ Скрипт установлен: $SCRIPT_DIR/$SCRIPT_NAME (версия $VERSION)"
fi

# 4. Создаём директорию состояния и файл логов
echo ""
echo "4. Настройка логирования и состояния..."
mkdir -p "$STATE_DIR"
mkdir -p "$COMPONENTS_DIR"
touch /var/log/auto-block.log
chmod 644 /var/log/auto-block.log
# По умолчанию включаем модуль suspicious (legacy + новый формат)
touch "$STATE_DIR/enabled"
chmod 644 "$STATE_DIR/enabled"
# По умолчанию включаем компонент suspicious
touch "$COMPONENTS_DIR/suspicious.enabled"
chmod 644 "$COMPONENTS_DIR/suspicious.enabled"
# По умолчанию включаем компонент country-block
touch "$COMPONENTS_DIR/country.enabled"
chmod 644 "$COMPONENTS_DIR/country.enabled"
# Создаём файл белого списка IP (пустой по умолчанию)
touch "$STATE_DIR/whitelist.txt"
chmod 644 "$STATE_DIR/whitelist.txt"
# Сохраняем выбранный профиль CMS
echo "$CMS_PROFILE" > "$STATE_DIR/profile"
chmod 644 "$STATE_DIR/profile"
# Если пользователь указал конкретный access_log — сохраняем его,
# чтобы основной скрипт всегда анализировал нужный сайт
if [ -n "$CUSTOM_ACCESS_LOG" ]; then
    echo "$CUSTOM_ACCESS_LOG" > "$STATE_DIR/access_log"
    chmod 644 "$STATE_DIR/access_log"
    echo "   ✓ Путь к access_log сохранён: $CUSTOM_ACCESS_LOG"
fi
echo "   ✓ Файл логов: /var/log/auto-block.log"
echo "   ✓ Директория состояния: $STATE_DIR"
echo "   ✓ Модуль suspicious включен по умолчанию"
echo "   ✓ Модуль country включен по умолчанию"
echo "   ✓ Файл белого списка IP создан: $STATE_DIR/whitelist.txt"
echo "   ✓ Профиль сайта сохранён: $CMS_PROFILE"

# 4b. Скачивание архива всех зон стран (один архив вместо отдельных файлов)
echo ""
echo "4b. Загрузка архива зон стран (all-zones)..."
mkdir -p "$ZONES_DIR"
TAR_TMP="/tmp/all-zones.$$.tar.gz"
if curl -sSfL --connect-timeout 30 --max-time 120 "$ALL_ZONES_URL" -o "$TAR_TMP" 2>/dev/null || wget -q -O "$TAR_TMP" --timeout=60 "$ALL_ZONES_URL" 2>/dev/null; then
    if [ -s "$TAR_TMP" ]; then
        tar -xzf "$TAR_TMP" -C "$ZONES_DIR" 2>/dev/null && echo "   ✓ Архив распакован в $ZONES_DIR" || echo "Не удалось распаковать архив"
        rm -f "$TAR_TMP"
    else
        echo "   ⚠ Пустой ответ от сервера, пропуск"
        rm -f "$TAR_TMP"
    fi
else
    echo "   ⚠ Не удалось скачать $ALL_ZONES_URL (сеть или сервер недоступен)"
    echo "   Запустите позже: auto-block-country.sh fetch-zones"
    rm -f "$TAR_TMP"
fi

# 5. Настраиваем автоматический запуск через cron
echo ""
echo "5. Настройка автоматического запуска..."
CRON_JOB="*/5 * * * * $SCRIPT_DIR/$SCRIPT_NAME >> /var/log/auto-block-cron.log 2>&1"

# Удаляем старую задачу если есть
(crontab -l 2>/dev/null | grep -v "$SCRIPT_NAME") | crontab -

# Добавляем новую задачу (каждые 5 минут)
(crontab -l 2>/dev/null; echo "$CRON_JOB") | crontab -

echo "   ✓ Настроен запуск каждые 5 минут через cron"

# 5b. Настраиваем автоматическое обновление блокировки по странам (архив зон + применение)
echo ""
echo "5b. Настройка автоматического обновления блокировки по странам..."
COUNTRY_CRON_JOB="0 */6 * * * $SCRIPT_DIR/auto-block-country.sh update >> /var/log/country-block.log 2>&1"

# Удаляем старую задачу если есть
(crontab -l 2>/dev/null | grep -v "auto-block-country.sh") | crontab -

# Добавляем новую задачу (каждые 6 часов: обновление архива зон + применение из локальной папки)
(crontab -l 2>/dev/null; echo "$COUNTRY_CRON_JOB") | crontab -

echo "   ✓ Обновление: загрузка архива all-zones.tar.gz и применение из $ZONES_DIR каждые 6 ч"
echo "   ✓ Логирование: /var/log/country-block.log"

# 6. Создаём скрипт для просмотра статистики
echo ""
echo "6. Создание скрипта статистики..."
cat > "$SCRIPT_DIR/auto-block-stats.sh" << 'STATS_EOF'
#!/bin/bash
STATE_DIR="/var/lib/auto-block"
COMPONENTS_DIR="$STATE_DIR/components"

is_enabled() {
    [ -f "$1" ]
}

echo "=== Статистика системы блокировки ==="
echo ""

# Статистика блокировок по странам
echo "🌍 Блокировки по странам:"
TOTAL_COUNTRIES=0

# Находим наборы стран автоматически по iptables (match-set <set> src)
COUNTRY_SETS=$(iptables -L INPUT -n -v 2>/dev/null \
    | awk '/match-set/ {for (i=1;i<=NF;i++) if ($i=="match-set") print $(i+1)}' \
    | grep -v '^blocked_ips$' \
    | sort -u)

if [ -z "$COUNTRY_SETS" ]; then
    echo "  Блокировки по странам не найдены"
else
    for country in $COUNTRY_SETS; do
        if ipset list "$country" >/dev/null 2>&1; then
            COUNT=$(ipset list "$country" | grep "Number of entries" | awk '{print $4}')
            if [ -n "$COUNT" ] && [ "$COUNT" != "0" ]; then
                TOTAL_COUNTRIES=$((TOTAL_COUNTRIES + COUNT))
                COUNTRY_NAME=$(echo "$country" | sed 's/^./\U&/')
                echo "  $COUNTRY_NAME: $COUNT IP"
            fi
        fi
    done
fi
if [ "$TOTAL_COUNTRIES" -gt 0 ]; then
    echo "  Всего заблокировано по странам: $TOTAL_COUNTRIES IP"
else
    echo "  Блокировки по странам не настроены"
fi

echo ""
echo "🤖 Автоматическая блокировка подозрительных IP:"
# Проверяем состояние компонента suspicious
if is_enabled "$COMPONENTS_DIR/suspicious.enabled" || [ -f "$STATE_DIR/enabled" ]; then
    echo "  Состояние: ✓ ВКЛЮЧЕН"
else
    echo "  Состояние: ✗ ОТКЛЮЧЕН"
fi
if ipset list blocked_ips >/dev/null 2>&1; then
    COUNT=$(ipset list blocked_ips | grep "Number of entries" | awk '{print $4}')
    echo "  Всего: $COUNT IP"
    echo ""
    echo "  Примеры заблокированных IP:"
    ipset list blocked_ips | grep -E "^[0-9]" | head -10
    if [ "$COUNT" -gt 10 ]; then
        echo "  ... и ещё $((COUNT - 10)) IP"
    fi
else
    echo "  Набор blocked_ips не найден"
fi

echo ""
echo "📊 Общая статистика iptables:"
echo "  Блокировки по странам:"
if [ -z "$COUNTRY_SETS" ]; then
    echo "    Блокировки по странам не найдены"
else
    for country in $COUNTRY_SETS; do
        if iptables -L INPUT -n -v | grep -q "match-set $country"; then
            STATS=$(iptables -L INPUT -n -v | grep "match-set $country" | awk '{print "    " $1 " пакетов, " $2 " байт"}')
            COUNTRY_NAME=$(echo "$country" | sed 's/^./\U&/')
            echo "    $COUNTRY_NAME: $STATS"
        fi
    done
fi
echo "  Автоматическая блокировка:"
if iptables -L INPUT -n -v | grep -q "match-set blocked_ips"; then
    iptables -L INPUT -n -v | grep "match-set blocked_ips" | awk '{print "    " $1 " пакетов, " $2 " байт"}'
else
    echo "    Правило не найдено"
fi

echo ""
echo "🗺️ Компонент блокировки по странам:"
if is_enabled "$COMPONENTS_DIR/country.enabled"; then
    echo "  Состояние: ✓ ВКЛЮЧЕН"
else
    echo "  Состояние: ✗ ОТКЛЮЧЕН"
fi

echo ""
echo "👥 CrowdSec:"
if is_enabled "$COMPONENTS_DIR/crowdsec.enabled"; then
    echo "  Флаг компонента: ✓ ВКЛЮЧЕН"
else
    echo "  Флаг компонента: ✗ ОТКЛЮЧЕН"
fi
if systemctl is-active --quiet crowdsec 2>/dev/null; then
    echo "  Сервис crowdsec: ✓ active"
else
    echo "  Сервис crowdsec: ✗ inactive"
fi
if systemctl is-active --quiet crowdsec-firewall-bouncer 2>/dev/null; then
    echo "  Сервис bouncer: ✓ active"
else
    echo "  Сервис bouncer: ✗ inactive"
fi

echo ""
echo "🛡️ Белый список IP:"
if [ -f "/var/lib/auto-block/whitelist.txt" ] && [ -s "/var/lib/auto-block/whitelist.txt" ]; then
    WHITELIST_COUNT=$(wc -l < /var/lib/auto-block/whitelist.txt | tr -d ' ')
    echo "  Всего: $WHITELIST_COUNT IP"
    echo ""
    echo "  IP в белом списке:"
    cat /var/lib/auto-block/whitelist.txt | while read -r ip; do
        [ -n "$ip" ] && echo "    - $ip"
    done
else
    echo "  Белый список пуст"
fi

echo ""
echo "📝 Последние блокировки (из лога):"
tail -10 /var/log/auto-block.log 2>/dev/null | grep "Заблокирован IP" | tail -5 || echo "  Логи пусты"

echo ""
echo "💡 Полезные команды:"
echo "  Все IP в наборе страны: ipset list china | head -20"
echo "  Все заблокированные IP: ipset list blocked_ips | head -20"
echo "  Разблокировать IP: ipset del blocked_ips IP_АДРЕС"
echo "  Управление белым списком: auto-block-control.sh whitelist-[add|remove|list] IP"
STATS_EOF

chmod +x "$SCRIPT_DIR/auto-block-stats.sh"
echo "   ✓ Создан скрипт: $SCRIPT_DIR/auto-block-stats.sh"

# 7. Создаём скрипт управления файрволом
echo ""
echo "7. Создание скрипта управления файрволом..."
cat > "$SCRIPT_DIR/auto-block-control.sh" << 'CONTROL_EOF'
#!/bin/bash
###############################################################################
# Скрипт модульного управления блокировками:
#  - suspicious (автоблокировка по логам)
#  - country (блокировка по странам)
#  - crowdsec (crowdsec + firewall bouncer)
###############################################################################

STATE_DIR="/var/lib/auto-block"
COMPONENTS_DIR="$STATE_DIR/components"
LEGACY_STATE_FILE="$STATE_DIR/enabled"
SUSPICIOUS_STATE_FILE="$COMPONENTS_DIR/suspicious.enabled"
COUNTRY_STATE_FILE="$COMPONENTS_DIR/country.enabled"
CROWDSEC_STATE_FILE="$COMPONENTS_DIR/crowdsec.enabled"
COUNTRY_CONFIG_FILE="$STATE_DIR/country-block.conf"
WHITELIST_FILE="$STATE_DIR/whitelist.txt"
SCRIPT_DIR="/usr/local/bin"
SCRIPT_NAME="auto-block-suspicious.sh"

# Проверка прав root
if [ "$EUID" -ne 0 ]; then
    echo "Ошибка: скрипт должен запускаться от root"
    exit 1
fi

# Создаём директорию состояния если её нет
mkdir -p "$STATE_DIR"
mkdir -p "$COMPONENTS_DIR"

# Кросс-платформенное сохранение правил iptables
persist_iptables_rules() {
    if command -v netfilter-persistent >/dev/null 2>&1; then
        if netfilter-persistent save >/dev/null 2>&1; then
            return 0
        fi
    fi

    if [ -d "/etc/iptables" ]; then
        mkdir -p /etc/iptables 2>/dev/null || true
        if iptables-save > /etc/iptables/rules.v4 2>/dev/null; then
            return 0
        fi
    fi

    if iptables-save > /etc/sysconfig/iptables 2>/dev/null; then
        return 0
    fi

    echo "⚠ Не удалось сохранить правила iptables (до перезагрузки они активны)"
    return 1
}

# Загрузка списка стран из конфига (формат строк: name:code)
load_countries() {
    if [ ! -f "$COUNTRY_CONFIG_FILE" ]; then
        return
    fi
    awk -F: 'NF==2 && $1 !~ /^#/ && $1 != "" && $2 != "" {print $1":"$2}' "$COUNTRY_CONFIG_FILE"
}

is_enabled() {
    [ -f "$1" ]
}

enable_suspicious() {
    if is_enabled "$SUSPICIOUS_STATE_FILE"; then
        echo "Модуль suspicious уже включен"
        return 0
    fi

    touch "$SUSPICIOUS_STATE_FILE"
    chmod 644 "$SUSPICIOUS_STATE_FILE"
    # Legacy-флаг для обратной совместимости со старыми версиями скрипта
    touch "$LEGACY_STATE_FILE"
    chmod 644 "$LEGACY_STATE_FILE"
    echo "✓ Модуль suspicious включен"

    # Восстанавливаем правило iptables если его нет
    if ! iptables -C INPUT -m set --match-set blocked_ips src -j DROP 2>/dev/null; then
        iptables -I INPUT -m set --match-set blocked_ips src -j DROP 2>/dev/null
        persist_iptables_rules >/dev/null 2>&1 || true
        echo "✓ Правило iptables для blocked_ips добавлено"
    fi

    echo "Анализ suspicious будет выполняться по cron."
}

disable_suspicious() {
    if ! is_enabled "$SUSPICIOUS_STATE_FILE" && [ ! -f "$LEGACY_STATE_FILE" ]; then
        echo "Модуль suspicious уже отключен"
        return 0
    fi

    rm -f "$SUSPICIOUS_STATE_FILE" "$LEGACY_STATE_FILE"
    echo "✓ Модуль suspicious отключен"

    # Удаляем все правила suspicious
    local removed=0
    while iptables -D INPUT -m set --match-set blocked_ips src -j DROP 2>/dev/null; do
        ((removed++))
    done
    if [ "$removed" -gt 0 ]; then
        persist_iptables_rules >/dev/null 2>&1 || true
        echo "✓ Удалено правил blocked_ips: $removed"
    fi

    # Очищаем набор blocked_ips, чтобы не оставались старые автоблокировки
    if ipset list blocked_ips >/dev/null 2>&1; then
        local count=$(ipset list blocked_ips | grep "Number of entries" | awk '{print $4}')
        if [ -n "$count" ] && [ "$count" != "0" ]; then
            ipset flush blocked_ips 2>/dev/null
            echo "✓ Очищен набор blocked_ips ($count IP удалено)"
        else
            echo "✓ Набор blocked_ips уже пуст"
        fi
    fi

    echo "Анализ suspicious остановлен."
}

enable_country() {
    if is_enabled "$COUNTRY_STATE_FILE"; then
        echo "Модуль country уже включен"
        return 0
    fi

    touch "$COUNTRY_STATE_FILE"
    chmod 644 "$COUNTRY_STATE_FILE"
    echo "✓ Модуль country включен"

    local entries country line
    entries=$(load_countries)
    for line in $entries; do
        country="${line%%:*}"
        if ipset list "$country" >/dev/null 2>&1; then
            if ! iptables -C INPUT -m set --match-set "$country" src -j DROP 2>/dev/null; then
                iptables -I INPUT 3 -m set --match-set "$country" src -j DROP
                echo "✓ Добавлено правило для страны: $country"
            fi
        fi
    done
    persist_iptables_rules >/dev/null 2>&1 || true
}

disable_country() {
    if ! is_enabled "$COUNTRY_STATE_FILE"; then
        echo "Модуль country уже отключен"
        return 0
    fi

    rm -f "$COUNTRY_STATE_FILE"
    echo "✓ Модуль country отключен"

    local entries country line removed_total removed
    entries=$(load_countries)
    removed_total=0
    for line in $entries; do
        country="${line%%:*}"
        removed=0
        while iptables -D INPUT -m set --match-set "$country" src -j DROP 2>/dev/null; do
            ((removed++))
            ((removed_total++))
        done
        if [ "$removed" -gt 0 ]; then
            echo "✓ Удалено правил для $country: $removed"
        fi
    done

    if [ "$removed_total" -gt 0 ]; then
        persist_iptables_rules >/dev/null 2>&1 || true
    fi
}

enable_crowdsec() {
    if ! systemctl list-unit-files 2>/dev/null | grep -q "^crowdsec\.service"; then
        echo "✗ CrowdSec не установлен (service crowdsec не найден)"
        return 1
    fi

    touch "$CROWDSEC_STATE_FILE"
    chmod 644 "$CROWDSEC_STATE_FILE"

    systemctl enable crowdsec >/dev/null 2>&1 || true
    systemctl restart crowdsec
    systemctl enable crowdsec-firewall-bouncer >/dev/null 2>&1 || true
    systemctl restart crowdsec-firewall-bouncer >/dev/null 2>&1 || true
    echo "✓ CrowdSec включен"
}

disable_crowdsec() {
    rm -f "$CROWDSEC_STATE_FILE"
    systemctl stop crowdsec-firewall-bouncer >/dev/null 2>&1 || true
    systemctl disable crowdsec-firewall-bouncer >/dev/null 2>&1 || true
    systemctl stop crowdsec >/dev/null 2>&1 || true
    systemctl disable crowdsec >/dev/null 2>&1 || true
    echo "✓ CrowdSec отключен"
}

show_status() {
    echo "=== Статус модулей блокировки ==="
    echo ""

    echo "[suspicious]"
    if is_enabled "$SUSPICIOUS_STATE_FILE" || [ -f "$LEGACY_STATE_FILE" ]; then
        echo "  Состояние: ✓ ВКЛЮЧЕН"
    else
        echo "  Состояние: ✗ ОТКЛЮЧЕН"
    fi
    if iptables -C INPUT -m set --match-set blocked_ips src -j DROP 2>/dev/null; then
        echo "  Правило iptables: ✓ Активно"
    else
        echo "  Правило iptables: ✗ Не найдено"
    fi
    if ipset list blocked_ips >/dev/null 2>&1; then
        local count=$(ipset list blocked_ips | grep "Number of entries" | awk '{print $4}')
        echo "  Набор blocked_ips: ✓ Существует ($count IP)"
    else
        echo "  Набор blocked_ips: ✗ Не найден"
    fi

    echo ""
    echo "[country]"
    if is_enabled "$COUNTRY_STATE_FILE"; then
        echo "  Состояние: ✓ ВКЛЮЧЕН"
    else
        echo "  Состояние: ✗ ОТКЛЮЧЕН"
    fi
    if [ -f "$COUNTRY_CONFIG_FILE" ] && [ -s "$COUNTRY_CONFIG_FILE" ]; then
        echo "  Конфиг стран:"
        cat "$COUNTRY_CONFIG_FILE" | sed 's/^/    - /'
    else
        echo "  Конфиг стран: пуст"
    fi

    echo ""
    echo "[crowdsec]"
    if is_enabled "$CROWDSEC_STATE_FILE"; then
        echo "  Флаг компонента: ✓ ВКЛЮЧЕН"
    else
        echo "  Флаг компонента: ✗ ОТКЛЮЧЕН"
    fi
    if systemctl is-active --quiet crowdsec 2>/dev/null; then
        echo "  Сервис crowdsec: ✓ active"
    else
        echo "  Сервис crowdsec: ✗ inactive"
    fi
    if systemctl is-active --quiet crowdsec-firewall-bouncer 2>/dev/null; then
        echo "  Сервис bouncer: ✓ active"
    else
        echo "  Сервис bouncer: ✗ inactive"
    fi

    echo ""
    echo "[cron]"
    if crontab -l 2>/dev/null | grep -q "$SCRIPT_NAME"; then
        echo "  suspicious: ✓ настроен"
    else
        echo "  suspicious: ✗ не найден"
    fi
    if crontab -l 2>/dev/null | grep -q "auto-block-country.sh update"; then
        echo "  country update: ✓ настроен"
    else
        echo "  country update: ✗ не найден"
    fi

    echo ""
    echo "[whitelist]"
    if [ -f "$WHITELIST_FILE" ] && [ -s "$WHITELIST_FILE" ]; then
        local whitelist_count=$(wc -l < "$WHITELIST_FILE" | tr -d ' ')
        echo "  ✓ Активен ($whitelist_count IP)"
    else
        echo "  ✗ Пуст"
    fi

    echo ""
    echo "Использование:"
    echo "  suspicious-enable|suspicious-disable"
    echo "  country-enable|country-disable"
    echo "  crowdsec-enable|crowdsec-disable"
    echo "  enable-all|disable-all|status"
    echo "  whitelist-add IP | whitelist-remove IP | whitelist-list"
}

# Функция добавления IP в белый список
whitelist_add() {
    local ip=$1
    
    if [ -z "$ip" ]; then
        echo "Ошибка: укажите IP адрес"
        echo "Использование: $0 whitelist-add IP_АДРЕС"
        exit 1
    fi
    
    # Простая проверка формата IP (IPv4)
    if ! [[ "$ip" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
        echo "Ошибка: неверный формат IP адреса: $ip"
        exit 1
    fi
    
    # Создаём файл если его нет
    touch "$WHITELIST_FILE"
    
    # Проверяем, не добавлен ли уже IP
    if grep -qFx "$ip" "$WHITELIST_FILE" 2>/dev/null; then
        echo "IP $ip уже в белом списке"
        return 0
    fi
    
    # Добавляем IP
    echo "$ip" >> "$WHITELIST_FILE"
    echo "✓ IP $ip добавлен в белый список"
    
    # Если IP был заблокирован, разблокируем его
    if ipset test blocked_ips "$ip" 2>/dev/null | grep -q "is in set"; then
        ipset del blocked_ips "$ip" 2>/dev/null
        echo "✓ IP $ip разблокирован (был в списке блокировки)"
    fi
}

# Функция удаления IP из белого списка
whitelist_remove() {
    local ip=$1
    
    if [ -z "$ip" ]; then
        echo "Ошибка: укажите IP адрес"
        echo "Использование: $0 whitelist-remove IP_АДРЕС"
        exit 1
    fi
    
    if [ ! -f "$WHITELIST_FILE" ]; then
        echo "Файл белого списка не существует"
        return 0
    fi
    
    # Проверяем, есть ли IP в списке
    if ! grep -qFx "$ip" "$WHITELIST_FILE" 2>/dev/null; then
        echo "IP $ip не найден в белом списке"
        return 0
    fi
    
    # Удаляем IP
    grep -vFx "$ip" "$WHITELIST_FILE" > "${WHITELIST_FILE}.tmp" && mv "${WHITELIST_FILE}.tmp" "$WHITELIST_FILE"
    echo "✓ IP $ip удалён из белого списка"
}

# Функция показа белого списка
whitelist_list() {
    if [ ! -f "$WHITELIST_FILE" ] || [ ! -s "$WHITELIST_FILE" ]; then
        echo "Белый список пуст"
        return 0
    fi
    
    local count=$(wc -l < "$WHITELIST_FILE" | tr -d ' ')
    echo "=== Белый список IP ($count адресов) ==="
    echo ""
    cat "$WHITELIST_FILE" | while read -r ip; do
        [ -n "$ip" ] && echo "  $ip"
    done
}

# Обработка аргументов
case "${1:-status}" in
    enable)
        enable_suspicious
        ;;
    disable)
        disable_suspicious
        ;;
    suspicious-enable)
        enable_suspicious
        ;;
    suspicious-disable)
        disable_suspicious
        ;;
    country-enable)
        enable_country
        ;;
    country-disable)
        disable_country
        ;;
    crowdsec-enable)
        enable_crowdsec
        ;;
    crowdsec-disable)
        disable_crowdsec
        ;;
    enable-all)
        enable_suspicious
        enable_country
        enable_crowdsec || true
        ;;
    disable-all)
        disable_suspicious
        disable_country
        disable_crowdsec
        ;;
    status)
        show_status
        ;;
    whitelist-add)
        whitelist_add "$2"
        ;;
    whitelist-remove)
        whitelist_remove "$2"
        ;;
    whitelist-list)
        whitelist_list
        ;;
    *)
        echo "Использование: $0 [status|suspicious-enable|suspicious-disable|country-enable|country-disable|crowdsec-enable|crowdsec-disable|enable-all|disable-all|whitelist-add IP|whitelist-remove IP|whitelist-list]"
        exit 1
        ;;
esac
CONTROL_EOF

chmod +x "$SCRIPT_DIR/auto-block-control.sh"
echo "   ✓ Создан скрипт: $SCRIPT_DIR/auto-block-control.sh"

# 8. Создаём скрипт управления блокировкой по странам (локальные зоны из all-zones)
echo ""
echo "8. Создание скрипта блокировки по странам..."
cat > "$SCRIPT_DIR/auto-block-country.sh" << COUNTRY_EOF
#!/bin/bash
###############################################################################
# Блокировка по странам: один архив all-zones.tar.gz, локальные файлы зон.
# Использование:
#   auto-block-country.sh              - интерактивное меню
#   auto-block-country.sh update       - обновить архив зон и применить блокировки (cron)
#   auto-block-country.sh fetch-zones  - только скачать и распаковать архив зон
###############################################################################

STATE_DIR="/var/lib/auto-block"
COMPONENTS_DIR="\$STATE_DIR/components"
ZONES_DIR="\$STATE_DIR/all-zones"
ALL_ZONES_URL="https://www.ipdeny.com/ipblocks/data/countries/all-zones.tar.gz"
COUNTRY_STATE_FILE="\$COMPONENTS_DIR/country.enabled"
CONFIG_FILE="\$STATE_DIR/country-block.conf"
LOG_FILE="/var/log/country-block.log"

mkdir -p "\$STATE_DIR"
mkdir -p "\$COMPONENTS_DIR"
mkdir -p "\$ZONES_DIR"
touch "\$LOG_FILE"

log_message() {
    echo "\$(date '+%Y-%m-%d %H:%M:%S'): \$1" >> "\$LOG_FILE"
}

# Кросс-платформенное сохранение правил iptables
persist_iptables_rules() {
    if command -v netfilter-persistent >/dev/null 2>&1; then
        if netfilter-persistent save >/dev/null 2>&1; then
            return 0
        fi
    fi
    if [ -d "/etc/iptables" ]; then
        mkdir -p /etc/iptables 2>/dev/null || true
        if iptables-save > /etc/iptables/rules.v4 2>/dev/null; then
            return 0
        fi
    fi
    if iptables-save > /etc/sysconfig/iptables 2>/dev/null; then
        return 0
    fi
    log_message "WARNING: Failed to persist iptables rules (active until reboot)"
    return 1
}

ipset_exists() {
    ipset list "\$1" &>/dev/null
}

# Загрузка списка стран из конфига (формат строк: name:code)
load_countries() {
    if [ ! -f "\$CONFIG_FILE" ]; then
        return
    fi
    awk -F: 'NF==2 && \$1 !~ /^#/ && \$1 != "" && \$2 != "" {print \$1":"\$2}' "\$CONFIG_FILE"
}

is_country_block_enabled() {
    [ -f "\$COUNTRY_STATE_FILE" ]
}

# Скачать и распаковать all-zones.tar.gz в ZONES_DIR
fetch_zones() {
    if [ ! -d "\$ZONES_DIR" ]; then
        mkdir -p "\$ZONES_DIR"
    fi
    local TAR_TMP="\$(mktemp -t all-zones.XXXXXX.tar.gz)"
    log_message "Fetching all-zones from \$ALL_ZONES_URL"
    if curl -sSfL --connect-timeout 30 --max-time 120 "\$ALL_ZONES_URL" -o "\$TAR_TMP" 2>/dev/null || wget -q -O "\$TAR_TMP" --timeout=60 "\$ALL_ZONES_URL" 2>/dev/null; then
        if [ -s "\$TAR_TMP" ]; then
            if tar -xzf "\$TAR_TMP" -C "\$ZONES_DIR" 2>/dev/null; then
                log_message "Unpacked all-zones to \$ZONES_DIR"
                rm -f "\$TAR_TMP"
                return 0
            fi
        fi
    fi
    rm -f "\$TAR_TMP"
    log_message "ERROR: Failed to download or unpack all-zones"
    return 1
}

# Обновление блокировок только из локальных файлов зон (без wget по странам)
update_all_countries() {
    if ! is_country_block_enabled; then
        echo "Модуль country отключен. Включите: auto-block-control.sh country-enable"
        log_message "Country module disabled, update skipped"
        return 0
    fi

    # Сначала обновляем архив зон
    if ! fetch_zones; then
        if [ ! -d "\$ZONES_DIR" ] || [ -z "\$(ls -A "\$ZONES_DIR"/*.zone 2>/dev/null)" ]; then
            echo "Нет локальных зон. Запустите: $0 fetch-zones"
            log_message "No local zones, update skipped"
            return 1
        fi
        echo "Используем существующие локальные зоны (загрузка архива не удалась)."
    fi

    local entries
    entries=\$(load_countries)
    if [ -z "\$entries" ]; then
        echo "Список стран пуст. Добавьте страны через меню: $0"
        log_message "No countries configured, nothing to update"
        return 0
    fi

    while IFS= read -r line || [[ -n "\$line" ]]; do
        [[ "\$line" =~ ^# ]] && continue
        [[ ! "\$line" =~ : ]] && continue
        name="\${line%%:*}"
        code="\${line##*:}"
        name="\${name// /}"
        code="\${code// /}"
        [ -z "\$name" ] || [ -z "\$code" ] && continue

        zone_file="\$ZONES_DIR/\${code}.zone"
        if [ ! -f "\$zone_file" ] || [ ! -s "\$zone_file" ]; then
            log_message "SKIP \$name (\$code): нет или пустой \$zone_file"
            echo "  Пропуск \$name: нет \$code.zone"
            continue
        fi

        log_message "Starting \$name (\$code) from local \$zone_file"
        echo "  \$name (\$code)..."

        ipset create "\${name}_temp" hash:net 2>/dev/null || ipset flush "\${name}_temp"
        while read -r cidr; do
            [ -n "\$cidr" ] && ipset add "\${name}_temp" "\$cidr" 2>/dev/null || true
        done < "\$zone_file"

        cnt=\$(ipset list "\${name}_temp" 2>/dev/null | grep "Number of entries" | awk '{print \$4}')
        if [ -z "\$cnt" ] || [ "\$cnt" -eq 0 ]; then
            log_message "ERROR: \$name — пустой набор после загрузки"
            ipset destroy "\${name}_temp" 2>/dev/null || true
            continue
        fi

        if ipset_exists "\$name"; then
            ipset swap "\${name}_temp" "\$name"
            ipset destroy "\${name}_temp"
        else
            ipset rename "\${name}_temp" "\$name"
        fi

        ipset save "\$name" > "/etc/ipset.\$name" 2>/dev/null || true
        if ! iptables -C INPUT -m set --match-set "\$name" src -j DROP 2>/dev/null; then
            iptables -I INPUT 3 -m set --match-set "\$name" src -j DROP
            log_message "Added iptables rule for \$name at position 3"
        fi
        log_message "\$name updated. Entries: \$cnt"
        echo "    entries: \$cnt"
    done <<< "\$entries"

    persist_iptables_rules || true
    log_message "Local zones update finished"
}

# Список доступных зон (файлы *.zone в ZONES_DIR)
list_available_zones() {
    if [ ! -d "\$ZONES_DIR" ]; then
        echo "Папка зон не найдена. Запустите: $0 fetch-zones"
        return 1
    fi
    local zones=(\$(ls -1 "\$ZONES_DIR"/*.zone 2>/dev/null | xargs -I{} basename {} .zone | sort))
    if [ \${#zones[@]} -eq 0 ]; then
        echo "Нет файлов зон. Запустите: $0 fetch-zones"
        return 1
    fi
    printf '%s\n' "\${zones[@]}"
}

add_country() {
    echo "Добавление страны для блокировки."
    echo "  1) Выбрать из списка доступных зон (рекомендуется)"
    echo "  2) Ввести вручную (название и код)"
    read -p "Ваш выбор [1]: " add_choice

    if [ "\$add_choice" = "2" ]; then
        read -p "Название набора (латиницей, например china): " name
        read -p "Двухбуквенный код страны (cn, br, jp): " code
        name=\$(echo "\$name" | tr '[:upper:]' '[:lower:]')
        code=\$(echo "\$code" | tr '[:upper:]' '[:lower:]')
        if [[ ! "\$name" =~ ^[a-z0-9_-]+\$ ]]; then
            echo "Неверное имя набора."
            return 1
        fi
        if [[ ! "\$code" =~ ^[a-z]{2}\$ ]]; then
            echo "Неверный код страны."
            return 1
        fi
    else
        local zones
        zones=(\$(list_available_zones))
        if [ \${#zones[@]} -eq 0 ]; then
            echo "Сначала загрузите зоны: $0 fetch-zones"
            return 1
        fi
        echo "Доступные страны (код зоны):"
        local i=1
        for code in "\${zones[@]}"; do
            echo "  \$i) \$code"
            ((i++))
        done
        read -p "Номер страны для блокировки: " num
        if [[ ! "\$num" =~ ^[0-9]+\$ ]] || [ "\$num" -lt 1 ] || [ "\$num" -gt \${#zones[@]} ]; then
            echo "Неверный номер."
            return 1
        fi
        code="\${zones[\$((num-1))]}"
        name="\$code"
    fi

    touch "\$CONFIG_FILE"
    if grep -q "^\${name}:" "\$CONFIG_FILE" 2>/dev/null; then
        echo "Страна с именем \$name уже есть в конфиге."
        return 0
    fi
    echo "\${name}:\${code}" >> "\$CONFIG_FILE"
    echo "✓ Страна \$name (\$code) добавлена в конфиг."
}

remove_country() {
    if [ ! -f "\$CONFIG_FILE" ] || ! grep -q ":" "\$CONFIG_FILE" 2>/dev/null; then
        echo "Список стран пуст."
        return 0
    fi
    echo "Текущие страны:"
    nl -w2 -s") " "\$CONFIG_FILE"
    echo ""
    read -p "Введите название набора для удаления (как в конфиге): " name
    if ! grep -q "^\${name}:" "\$CONFIG_FILE" 2>/dev/null; then
        echo "Страна \$name не найдена в конфиге."
        return 0
    fi
    grep -v "^\${name}:" "\$CONFIG_FILE" > "\${CONFIG_FILE}.tmp" && mv "\${CONFIG_FILE}.tmp" "\$CONFIG_FILE"
    echo "✓ Страна \$name удалена из конфига."
}

list_countries() {
    if [ ! -f "\$CONFIG_FILE" ] || ! grep -q ":" "\$CONFIG_FILE" 2>/dev/null; then
        echo "Список стран пуст."
        return 0
    fi
    echo "=== Страны, включённые в блокировку ==="
    cat "\$CONFIG_FILE"
}

interactive_menu() {
    while true; do
        echo ""
        echo "=== Управление блокировкой по странам ==="
        echo "Конфиг: \$CONFIG_FILE"
        echo "Зоны:   \$ZONES_DIR"
        echo "1) Показать текущий список стран"
        echo "2) Добавить страну (выбор из зон или вручную)"
        echo "3) Удалить страну"
        echo "4) Обновить архив зон и применить блокировки"
        echo "5) Только загрузить архив зон (fetch-zones)"
        echo "6) Выход"
        read -p "Ваш выбор [6]: " choice

        case "\$choice" in
            1) list_countries ;;
            2) add_country ;;
            3) remove_country ;;
            4) update_all_countries ;;
            5) fetch_zones && echo "✓ Архив зон обновлён" ;;
            ""|6) break ;;
            *) echo "Неизвестный выбор." ;;
        esac
    done
}

if [ "\$EUID" -ne 0 ]; then
    echo "Ошибка: скрипт должен запускаться от root"
    exit 1
fi

case "\$1" in
    update)
        update_all_countries
        ;;
    fetch-zones)
        if fetch_zones; then
            echo "✓ Зоны загружены в \$ZONES_DIR"
        else
            echo "✗ Не удалось загрузить зоны"
            exit 1
        fi
        ;;
    *)
        interactive_menu
        ;;
esac
COUNTRY_EOF

chmod +x "$SCRIPT_DIR/auto-block-country.sh"
echo "   ✓ Создан скрипт: $SCRIPT_DIR/auto-block-country.sh"

# 9. Тестовый запуск
echo ""
echo "9. Тестовый запуск..."
if [ -f "$ACCESS_LOG" ]; then
    echo "   Запускаем анализ..."
    "$SCRIPT_DIR/$SCRIPT_NAME"
    echo "   ✓ Тест завершён. Проверьте /var/log/auto-block.log"
else
    echo "   ⚠ Лог-файл не найден, пропускаем тест"
fi

# 10. Опциональная установка CrowdSec
echo ""
read -p "Установить CrowdSec (IDS + firewall bouncer)? [y/N]: " CROWD_SEC_CHOICE
if [[ "$CROWD_SEC_CHOICE" =~ ^[Yy]$ ]]; then
    if [ -f "$INSTALLER_DIR/crowdsec-install.sh" ]; then
        echo "   Запуск установщика CrowdSec..."
        if ! bash "$INSTALLER_DIR/crowdsec-install.sh"; then
            echo "   ⚠ Установка CrowdSec завершилась с ошибкой."
            echo "   Основная система auto-block уже установлена и продолжит работу."
        fi
    else
        echo "   ⚠ Файл crowdsec-install.sh не найден в $INSTALLER_DIR"
        echo "   Установите CrowdSec вручную: bash crowdsec-install.sh"
    fi
else
    echo "   CrowdSec пропущен"
fi

echo ""
if [ $IS_UPDATE -eq 1 ]; then
    echo "=== Обновление завершено успешно! ==="
    echo ""
    echo "Изменения в версии $VERSION:"
    echo "  ✓ Блокировка по странам: один архив all-zones.tar.gz, локальная папка $ZONES_DIR"
    echo "  ✓ Выбор стран для блокировки из списка доступных зон (без ручного ввода кодов)"
    echo "  ✓ Cron каждые 6 ч: загрузка архива зон и применение правил из локальных файлов"
    echo "  ✓ Правила DROP по странам вставляются на позицию 3 (после ESTABLISHED и whitelist_google)"
    echo "  ✓ Команда: auto-block-country.sh fetch-zones — только обновить архив зон"
else
    echo "=== Установка завершена ==="
fi

echo ""
echo "Полезные команды:"
echo "  Статус модулей: $SCRIPT_DIR/auto-block-control.sh status"
echo "  Suspicious: $SCRIPT_DIR/auto-block-control.sh [suspicious-enable|suspicious-disable]"
echo "  Country: $SCRIPT_DIR/auto-block-control.sh [country-enable|country-disable]"
echo "  Зоны стран: $SCRIPT_DIR/auto-block-country.sh (меню), update, fetch-zones"
echo "  CrowdSec: $SCRIPT_DIR/auto-block-control.sh [crowdsec-enable|crowdsec-disable]"
echo "  Все сразу: $SCRIPT_DIR/auto-block-control.sh [enable-all|disable-all]"
echo "  Белый список IP: $SCRIPT_DIR/auto-block-control.sh [whitelist-add|whitelist-remove|whitelist-list] IP"
echo "  Просмотр статистики: $SCRIPT_DIR/auto-block-stats.sh"
echo "  Просмотр логов: tail -f /var/log/auto-block.log"
echo "  Ручной запуск: $SCRIPT_DIR/$SCRIPT_NAME"
echo "  Список заблокированных: ipset list blocked_ips"
echo "  Разблокировать IP: ipset del blocked_ips IP_АДРЕС"
echo "  Проверка версии: grep VERSION= $SCRIPT_DIR/$SCRIPT_NAME"
echo ""
echo "Важно: Скрипт теперь блокирует ТОЛЬКО IP, пытающиеся найти уязвимости."
echo "       Легитимные боты (Googlebot, Yandex, Bing и др.) НЕ блокируются."
echo ""
echo "CrowdSec (если установлен):"
echo "  Статус: systemctl status crowdsec crowdsec-firewall-bouncer"
echo "  Алерты: cscli alerts list"
echo "  Решения: cscli decisions list"
echo ""


#!/bin/bash
##############################################################################
# Универсальный установщик CrowdSec для разных платформ
# Поддерживает: Ubuntu/Debian, CentOS/RHEL 7-9, AlmaLinux, Rocky Linux
# Использование: bash crowdsec-install.sh [--lapi-url URL] [--lapi-key KEY] [--collections "list"] [--name NAME]
# Без WireGuard — только локальный whitelist (127.0.0.1)
##############################################################################

set -e

VERSION="1.0.2"
LAPI_URL=""
LAPI_KEY=""
INSTALL_COLLECTIONS="nginx sshd linux"
STATE_DIR="/var/lib/auto-block"
COMPONENTS_DIR="$STATE_DIR/components"
CROWDSEC_STATE_FILE="$COMPONENTS_DIR/crowdsec.enabled"

# Цвета для вывода
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

log_info() {
    echo -e "${GREEN}[INFO]${NC} $1"
}

log_warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

log_error() {
    echo -e "${RED}[ERROR]${NC} $1"
}

# Запуск yum в 2 шага:
# 1) строго по доке CrowdSec
# 2) fallback для серверов с "битым" сторонним репозиторием
yum_run() {
    if yum "$@"; then
        return 0
    fi

    log_warn "Стандартный yum-запуск не удался. Повтор с skip_if_unavailable и отключением проблемных сторонних репозиториев."
    yum \
        --setopt=skip_if_unavailable=true \
        --disablerepo=nodesource-nodejs \
        --disablerepo=nodesource-nsolid \
        --disablerepo=WANdisco-git \
        "$@"
}

# Проверка прав root
if [ "$EUID" -ne 0 ]; then
    log_error "Скрипт должен запускаться от root"
    exit 1
fi

# Парсинг аргументов
while [[ $# -gt 0 ]]; do
    case $1 in
        --lapi-url)
            LAPI_URL="$2"
            shift 2
            ;;
        --lapi-key)
            LAPI_KEY="$2"
            shift 2
            ;;
        --collections)
            INSTALL_COLLECTIONS="$2"
            shift 2
            ;;
        --name)
            MACHINE_NAME="$2"
            shift 2
            ;;
        *)
            echo "Неизвестный параметр: $1"
            echo "Использование: $0 [--lapi-url URL] [--lapi-key KEY] [--collections \"list\"] [--name NAME]"
            exit 1
            ;;
    esac
done

log_info "=== CrowdSec Installer v$VERSION ==="
echo ""

# Определение ОС и версии
detect_os() {
    if [ -f /etc/os-release ]; then
        . /etc/os-release
        OS=$ID
        OS_VERSION=${VERSION_ID:-}
        OS_PRETTY=$PRETTY_NAME
    else
        log_error "Не удалось определить операционную систему"
        exit 1
    fi

    log_info "Обнаружена ОС: $OS_PRETTY"
}

# Установка зависимостей
install_dependencies() {
    log_info "Установка зависимостей..."

    case $OS in
        ubuntu|debian)
            apt update -qq
            apt install -y curl gnupg apt-transport-https ipset iptables
            ;;
        centos|rhel|almalinux|rocky)
            yum_run install -y curl ipset iptables yum-utils
            ;;
        *)
            log_error "Неподдерживаемая ОС: $OS"
            exit 1
            ;;
    esac

    log_info "✓ Зависимости установлены"
}

# Добавление репозитория CrowdSec
add_crowdsec_repo() {
    log_info "Добавление репозитория CrowdSec..."

    case $OS in
        ubuntu|debian)
            curl -s https://install.crowdsec.net | bash
            apt update -qq
            ;;
        centos|rhel|almalinux|rocky)
            local major_version=$(echo "$OS_VERSION" | cut -d. -f1)
            [ -z "$major_version" ] && major_version=8

            cat > /etc/yum.repos.d/crowdsec.repo << REPO_EOF
[crowdsec_crowdsec]
name=crowdsec_crowdsec
baseurl=https://packagecloud.io/crowdsec/crowdsec/el/$major_version/\$basearch
repo_gpgcheck=0
gpgcheck=0
enabled=1
sslverify=1
sslcacert=/etc/pki/tls/certs/ca-bundle.crt
metadata_expire=3600
REPO_EOF

            yum_run clean all
            yum_run makecache -q
            ;;
    esac

    log_info "✓ Репозиторий добавлен"
}

# Проверка доступности пакета
check_package_available() {
    log_info "Проверка доступности CrowdSec в репозитории..."

    local version=""
    case $OS in
        ubuntu|debian)
            if ! apt-cache policy crowdsec 2>/dev/null | grep -q "Candidate:"; then
                log_error "Пакет crowdsec не найден в репозиториях"
                exit 1
            fi
            version=$(apt-cache policy crowdsec 2>/dev/null | grep "Candidate:" | awk '{print $2}')
            ;;
        centos|rhel|almalinux|rocky)
            if ! yum_run list crowdsec 2>/dev/null | grep -q crowdsec; then
                log_error "Пакет crowdsec не найден в репозиториях"
                exit 1
            fi
            version=$(yum_run list crowdsec 2>/dev/null | grep crowdsec | head -1 | awk '{print $2}')
            ;;
    esac

    log_info "✓ Доступна версия: ${version:-unknown}"
}

# Установка CrowdSec
install_crowdsec() {
    log_info "Установка CrowdSec Security Engine..."

    case $OS in
        ubuntu|debian)
            DEBIAN_FRONTEND=noninteractive apt install -y crowdsec
            ;;
        centos|rhel|almalinux|rocky)
            yum_run install -y crowdsec
            ;;
    esac

    log_info "✓ CrowdSec установлен"
}

# Установка bouncer
install_bouncer() {
    log_info "Установка firewall bouncer..."

    case $OS in
        ubuntu|debian)
            DEBIAN_FRONTEND=noninteractive apt install -y crowdsec-firewall-bouncer-iptables
            ;;
        centos|rhel|almalinux|rocky)
            yum_run install -y crowdsec-firewall-bouncer-iptables
            ;;
    esac

    log_info "✓ Bouncer установлен"
}

# Минимальный whitelist (только localhost, без WireGuard)
setup_whitelist() {
    log_info "Настройка whitelist (localhost)..."

    mkdir -p /etc/crowdsec/parsers/s02-enrich

    cat > /etc/crowdsec/parsers/s02-enrich/my-whitelists.yaml << 'WHITELIST_EOF'
name: my/whitelists
description: "Whitelist localhost"
whitelist:
  reason: "Localhost"
  cidr:
    - "127.0.0.1/32"
WHITELIST_EOF

    cscli parsers install crowdsecurity/whitelists --force 2>/dev/null || true
    log_info "✓ Whitelist настроен (127.0.0.1/32)"
}

# Установка коллекций
install_collections() {
    log_info "Установка коллекций: $INSTALL_COLLECTIONS"

    for collection in $INSTALL_COLLECTIONS; do
        cscli collections install "crowdsecurity/$collection" 2>/dev/null || log_warn "Коллекция $collection уже установлена или недоступна"
    done

    log_info "✓ Коллекции установлены"
}

# Подключение к центральному LAPI
setup_lapi_connection() {
    if [ -z "$LAPI_URL" ] || [ -z "$LAPI_KEY" ]; then
        log_warn "LAPI не настроен (требуются --lapi-url и --lapi-key)"
        return
    fi

    log_info "Подключение к центральному LAPI: $LAPI_URL"

    systemctl stop crowdsec 2>/dev/null || true

    local config_file="/etc/crowdsec/config.yaml"
    [ -f "$config_file" ] || { log_error "Конфиг CrowdSec не найден"; return; }

    cp "$config_file" "${config_file}.backup"

    # Обновление URL LAPI в конфиге (типичная структура api.server.listen_uri или api.client)
    if grep -q "url:" "$config_file"; then
        sed -i.tmp "s|url:.*|url: $LAPI_URL|" "$config_file"
        rm -f "${config_file}.tmp"
    fi

    # Credentials для подключения к LAPI
    cat > /etc/crowdsec/local_api_credentials.yaml << CRED_EOF
url: $LAPI_URL
login: $(hostname)
password: $LAPI_KEY
CRED_EOF

    if [ -n "$MACHINE_NAME" ]; then
        cscli machines add "$MACHINE_NAME" --password "$LAPI_KEY" --url "$LAPI_URL" 2>/dev/null || true
    else
        cscli machines add "$(hostname)" --password "$LAPI_KEY" --url "$LAPI_URL" 2>/dev/null || true
    fi

    log_info "✓ Подключено к LAPI"
}

# Запуск и проверка
start_and_verify() {
    log_info "Запуск сервисов..."

    systemctl restart crowdsec
    systemctl enable crowdsec
    systemctl restart crowdsec-firewall-bouncer 2>/dev/null || true
    systemctl enable crowdsec-firewall-bouncer 2>/dev/null || true

    sleep 3

    if systemctl is-active --quiet crowdsec; then
        log_info "✓ CrowdSec запущен"
    else
        log_error "CrowdSec не запустился"
        systemctl status crowdsec --no-pager || true
        exit 1
    fi

    if systemctl is-active --quiet crowdsec-firewall-bouncer 2>/dev/null; then
        log_info "✓ Bouncer запущен"
    else
        log_warn "Bouncer не запустился (проверьте: systemctl status crowdsec-firewall-bouncer)"
    fi

    echo ""
    log_info "=== Статус установки ==="
    cscli machines list 2>/dev/null || true
    cscli bouncers list 2>/dev/null || true
    cscli collections list 2>/dev/null || true
}

mark_crowdsec_enabled() {
    mkdir -p "$COMPONENTS_DIR"
    touch "$CROWDSEC_STATE_FILE"
    chmod 644 "$CROWDSEC_STATE_FILE"
    log_info "✓ Компонент CrowdSec отмечен как включённый в $CROWDSEC_STATE_FILE"
}

# Главная функция
main() {
    detect_os
    install_dependencies
    add_crowdsec_repo
    check_package_available
    install_crowdsec
    install_bouncer
    setup_whitelist
    install_collections

    if [ -n "$LAPI_URL" ] && [ -n "$LAPI_KEY" ]; then
        setup_lapi_connection
    fi

    start_and_verify
    mark_crowdsec_enabled

    echo ""
    log_info "=== Установка завершена успешно! ==="
    echo ""
    echo "Полезные команды:"
    echo "  Статус: systemctl status crowdsec"
    echo "  Логи: journalctl -u crowdsec -f"
    echo "  Метрики: cscli metrics"
    echo "  Алерты: cscli alerts list"
    echo "  Решения: cscli decisions list"
    echo ""

    if [ -z "$LAPI_URL" ]; then
        echo "Для подключения к Console:"
        echo "  1. Зарегистрируйтесь на https://app.crowdsec.net"
        echo "  2. Выполните: cscli console enroll <ваш_ключ>"
        echo "  3. Перезапустите: systemctl restart crowdsec"
        echo ""
    fi
}

main

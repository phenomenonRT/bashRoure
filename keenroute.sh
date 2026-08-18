#!/bin/sh
# =====================================================================
#  keenroute.sh — маршрутизация трафика по доменам/IP через
#  штатные "Политики доступа" (Приоритеты подключений) Keenetic
# =====================================================================
#
#  ИДЕЯ:
#   1) Вы один раз создаёте политику(и) доступа в веб-интерфейсе:
#        Интернет -> Приоритеты подключений -> Политики доступа
#      и назначаете туда нужные WAN/VPN-подключения с приоритетом.
#      Это делает сам Keenetic: создаёт fwmark, таблицу маршрутизации,
#      следит за обрывом связи и переключением на резервный канал.
#
#   2) Этот скрипт узнаёт fwmark созданной политики через локальный
#      RCI (127.0.0.1:79 — доступен без авторизации только если
#      скрипт выполняется локально на самом роутере), создаёт ipset
#      с адресами нужных доменов/подсетей и через iptables/CONNMARK
#      направляет трафик на эти адреса с тем же fwmark, что и у
#      политики — дальше пакет летит по правилам, которые уже
#      настроены в "Приоритеты подключений".
#
#  НЕОБХОДИМЫЕ ПАКЕТЫ ENTWARE:
#   Для работы скрипта требуется установить в Entware следующие пакеты:
#     opkg update
#     opkg install iptables ipset curl jq dnsmasq-full
#
#   Описание пакетов:
#   - iptables      — управление правилами маркировки и маршрутизации (mangle)
#   - ipset         — создание и ведение высокоскоростных списков IP/подсетей
#   - curl          — получение данных от локального RCI API Keenetic (порт 79)
#   - jq            — извлечение fwmark из JSON-ответов RCI API
#   - dnsmasq-full  — DNS-сервер с поддержкой опции ipset для доменов
#
#  УСТАНОВКА И ЗАПУСК:
#   1. opkg update && opkg install iptables ipset curl jq dnsmasq-full
#   2. Скопируйте файл на роутер: /opt/etc/keenroute/keenroute.sh
#   3. chmod +x /opt/etc/keenroute/keenroute.sh
#   4. /opt/etc/keenroute/keenroute.sh install   — настроит автозапуск и хук NDM
#   5. /opt/etc/keenroute/keenroute.sh start     — запустит маршрутизацию
#
#  ОСТАНОВКА И УДАЛЕНИЕ:
#   - Остановить маршрутизацию (снять правила iptables):
#       /opt/etc/keenroute/keenroute.sh stop
#
#   - Полностью удалить из системы (снять правила, удалить автозапуск, хук и конфиг dnsmasq):
#       /opt/etc/keenroute/keenroute.sh uninstall
#
#   - Удалить папку со скриптом и списками:
#       rm -rf /opt/etc/keenroute
#
# =====================================================================

set -eu

SELF="$(readlink -f "$0")"
BASE_DIR="$(dirname "$SELF")"
CONF_FILE="${BASE_DIR}/keenroute.conf"
RUN_DIR="/opt/var/run/keenroute"
DNSMASQ_DIR="/opt/etc/dnsmasq.d"
INIT_SCRIPT="/opt/etc/init.d/S52keenroute"
NETFILTER_HOOK="/opt/etc/ndm/netfilter.d/070-keenroute.sh"
IPV4_APPLY="${RUN_DIR}/apply4.sh"
IPV6_APPLY="${RUN_DIR}/apply6.sh"
CHAIN_PRE="KEENROUTE_PRE"
CHAIN_OUT="KEENROUTE_OUT"

log() { logger -t keenroute -- "$*" 2>/dev/null || echo "[keenroute] $*"; }
die() { log "ERROR: $*"; echo "ERROR: $*" >&2; exit 1; }

# Проверка поддержки IPv6 в системе
check_ipv6() {
    [ -f /proc/net/if_inet6 ]
}

# Проверка наличия всех необходимых утилит Entware
check_dependencies() {
    MISSING=""
    for cmd in iptables ipset curl jq; do
        if ! command -v "$cmd" >/dev/null 2>&1; then
            MISSING="$MISSING $cmd"
        fi
    done
    if [ -n "$MISSING" ]; then
        die "Отсутствуют утилиты:$MISSING. Установите их командой: opkg update && opkg install iptables ipset curl jq dnsmasq-full"
    fi
}

# ---------------------------------------------------------------------
# Конфиг по умолчанию, если keenroute.conf ещё не создан
# ---------------------------------------------------------------------
write_default_conf() {
    cat > "$CONF_FILE" <<'EOF'
# =====================================================================
# keenroute.conf — список правил маршрутизации
#
# Формат строки:
#   ИМЯ_НАБОРА  ТИП  ПОЛИТИКА  ИСТОЧНИК
#
#   ИМЯ_НАБОРА — имя ipset, латиницей, без пробелов (до 29 символов)
#   ТИП        — domains (список доменов) | cidr (список подсетей CIDR)
#   ПОЛИТИКА   — точное имя (description) или название политики доступа Keenetic,
#                созданной в "Приоритеты подключений"
#   ИСТОЧНИК   — путь к файлу со списком (по одного значению в строке,
#                строки, начинающиеся с #, игнорируются)
#
# Примеры:
# vpn_work   domains  VPN_WORK    /opt/etc/keenroute/lists/work.domains
# vpn_geo    cidr     VPN_GEO     /opt/etc/keenroute/lists/geo.cidr
# =====================================================================

vpn_domains  domains  VPN  /opt/etc/keenroute/lists/domains.list
vpn_nets     cidr     VPN  /opt/etc/keenroute/lists/nets.list
EOF
    mkdir -p "${BASE_DIR}/lists"
    [ -f "${BASE_DIR}/lists/domains.list" ] || cat > "${BASE_DIR}/lists/domains.list" <<'EOF'
# по одному домену в строке, например:
# example.com
# youtube.com
EOF
    [ -f "${BASE_DIR}/lists/nets.list" ] || cat > "${BASE_DIR}/lists/nets.list" <<'EOF'
# по одной подсети в строке, например:
# 1.2.3.0/24
EOF
    log "создан конфиг по умолчанию: $CONF_FILE"
}

[ -f "$CONF_FILE" ] || write_default_conf

# ---------------------------------------------------------------------
# Разбор keenroute.conf, пропуская комментарии/пустые строки и \r
# ---------------------------------------------------------------------
each_rule() {
    [ -f "$CONF_FILE" ] || return 0
    grep -Ev '^\s*(#|$)' "$CONF_FILE" | tr -d '\r' || true
}

# ---------------------------------------------------------------------
# Получение fwmark политики через локальный RCI с повторными попытками
# ---------------------------------------------------------------------
get_policy_mark() {
    POLICY_NAME="$1"
    MARK=""
    
    # До 15 попыток ожидания ответа RCI на порту 79 (актуально при старте роутера)
    for i in $(seq 1 15); do
        RESP=$(curl -s --connect-timeout 2 "http://127.0.0.1:79/rci/show/ip/policy" 2>/dev/null || true)
        if [ -n "$RESP" ]; then
            MARK=$(echo "$RESP" | jq -r --arg name "$POLICY_NAME" \
                '.[] | select(.description==$name or .name==$name) | .mark' 2>/dev/null | head -n1 || true)
            [ -n "$MARK" ] && [ "$MARK" != "null" ] && break
        fi
        sleep 2
    done

    if [ -z "${MARK:-}" ] || [ "$MARK" = "null" ]; then
        die "политика доступа '$POLICY_NAME' не найдена. Создайте её в Интернет -> Приоритеты подключений -> Политики доступа."
    fi

    # Нормализация формата маркера к hex (0x...)
    case "$MARK" in
        0x*|0X*) echo "$MARK" ;;
        *)       printf "0x%x\n" "$MARK" 2>/dev/null || echo "$MARK" ;;
    esac
}

# ---------------------------------------------------------------------
# Создание ipset-ов
# ---------------------------------------------------------------------
create_ipsets() {
    TMP_RULES=$(mktemp)
    each_rule > "$TMP_RULES"

    while read -r SET_NAME TYPE POLICY SRC_FILE || [ -n "$SET_NAME" ]; do
        [ -n "$SET_NAME" ] || continue
        case "$TYPE" in
            domains)
                ipset create "$SET_NAME" hash:ip timeout 86400 -exist
                if check_ipv6; then
                    ipset create "${SET_NAME}6" hash:ip timeout 86400 family inet6 -exist
                fi
                ;;
            cidr)
                ipset create "$SET_NAME" hash:net -exist
                if check_ipv6; then
                    ipset create "${SET_NAME}6" hash:net family inet6 -exist
                fi
                ;;
            *)
                log "неизвестный тип '$TYPE' для набора $SET_NAME, пропуск"
                ;;
        esac
    done < "$TMP_RULES"

    rm -f "$TMP_RULES"
}

# ---------------------------------------------------------------------
# Наполнение ipset для правил типа cidr (статические подсети)
# ---------------------------------------------------------------------
fill_cidr_sets() {
    TMP_RULES=$(mktemp)
    each_rule > "$TMP_RULES"

    while read -r SET_NAME TYPE POLICY SRC_FILE || [ -n "$SET_NAME" ]; do
        [ "$TYPE" = "cidr" ] || continue
        [ -f "$SRC_FILE" ] || { log "нет файла $SRC_FILE, пропуск"; continue; }
        
        grep -Ev '^\s*(#|$)' "$SRC_FILE" | tr -d '\r' | while read -r NET || [ -n "$NET" ]; do
            [ -n "$NET" ] || continue
            case "$NET" in
                *:*) 
                    if check_ipv6; then
                        ipset add "${SET_NAME}6" "$NET" -exist 2>/dev/null || true
                    fi
                    ;;
                *)   
                    ipset add "$SET_NAME" "$NET" -exist 2>/dev/null || true
                    ;;
            esac
        done
    done < "$TMP_RULES"

    rm -f "$TMP_RULES"
}

# ---------------------------------------------------------------------
# Генерация конфигурации dnsmasq: ipset=/domain/имя_набора
# ---------------------------------------------------------------------
generate_dnsmasq_conf() {
    mkdir -p "$DNSMASQ_DIR"
    OUT="${DNSMASQ_DIR}/keenroute-ipset.conf"
    : > "$OUT"

    TMP_RULES=$(mktemp)
    each_rule > "$TMP_RULES"

    HAS_V6=$(check_ipv6 && echo "1" || echo "0")

    while read -r SET_NAME TYPE POLICY SRC_FILE || [ -n "$SET_NAME" ]; do
        [ "$TYPE" = "domains" ] || continue
        [ -f "$SRC_FILE" ] || { log "нет файла $SRC_FILE, пропуск"; continue; }

        grep -Ev '^\s*(#|$)' "$SRC_FILE" | tr -d '\r' | while read -r DOMAIN || [ -n "$DOMAIN" ]; do
            [ -n "$DOMAIN" ] || continue
            if [ "$HAS_V6" = "1" ]; then
                echo "ipset=/${DOMAIN}/${SET_NAME},${SET_NAME}6" >> "$OUT"
            else
                echo "ipset=/${DOMAIN}/${SET_NAME}" >> "$OUT"
            fi
        done
    done < "$TMP_RULES"

    rm -f "$TMP_RULES"
    log "сгенерирован $OUT"
}

reload_dnsmasq() {
    if [ -x /opt/etc/init.d/S56dnsmasq ]; then
        /opt/etc/init.d/S56dnsmasq reload >/dev/null 2>&1 || /opt/etc/init.d/S56dnsmasq restart >/dev/null 2>&1 || true
    else
        log "ВНИМАНИЕ: Entware dnsmasq не найден. Автопополнение ipset по доменам работать не будет."
    fi
}

# ---------------------------------------------------------------------
# Сборка iptables-скриптов маркировки трафика (v4/v6)
# ---------------------------------------------------------------------
build_apply_scripts() {
    mkdir -p "$RUN_DIR"

    {
        echo "#!/bin/sh"
        echo "iptables -w -t mangle -N $CHAIN_PRE 2>/dev/null || iptables -w -t mangle -F $CHAIN_PRE"
        echo "iptables -w -t mangle -N $CHAIN_OUT 2>/dev/null || iptables -w -t mangle -F $CHAIN_OUT"
    } > "$IPV4_APPLY"

    if check_ipv6; then
        {
            echo "#!/bin/sh"
            echo "ip6tables -w -t mangle -N $CHAIN_PRE 2>/dev/null || ip6tables -w -t mangle -F $CHAIN_PRE"
            echo "ip6tables -w -t mangle -N $CHAIN_OUT 2>/dev/null || ip6tables -w -t mangle -F $CHAIN_OUT"
        } > "$IPV6_APPLY"
    fi

    TMP_RULES=$(mktemp)
    each_rule > "$TMP_RULES"

    while read -r SET_NAME TYPE POLICY SRC_FILE || [ -n "$SET_NAME" ]; do
        [ -n "$SET_NAME" ] || continue
        MARK=$(get_policy_mark "$POLICY")

        # Маркировка только целевого трафика, совпадающего с ipset:
        # 1. Восстановить метку для существующих соединений из этого ipset
        # 2. Установить маркер пакета и сохранить его в connmark для новых соединений
        {
            echo "iptables -w -t mangle -A $CHAIN_PRE -m set --match-set $SET_NAME dst -j CONNMARK --restore-mark"
            echo "iptables -w -t mangle -A $CHAIN_PRE -m set --match-set $SET_NAME dst -m conntrack --ctstate NEW -j MARK --set-mark ${MARK}"
            echo "iptables -w -t mangle -A $CHAIN_PRE -m set --match-set $SET_NAME dst -m conntrack --ctstate NEW -j CONNMARK --save-mark"
            
            echo "iptables -w -t mangle -A $CHAIN_OUT -m set --match-set $SET_NAME dst -j CONNMARK --restore-mark"
            echo "iptables -w -t mangle -A $CHAIN_OUT -m set --match-set $SET_NAME dst -m conntrack --ctstate NEW -j MARK --set-mark ${MARK}"
            echo "iptables -w -t mangle -A $CHAIN_OUT -m set --match-set $SET_NAME dst -m conntrack --ctstate NEW -j CONNMARK --save-mark"
        } >> "$IPV4_APPLY"

        if check_ipv6; then
            {
                echo "ip6tables -w -t mangle -A $CHAIN_PRE -m set --match-set ${SET_NAME}6 dst -j CONNMARK --restore-mark"
                echo "ip6tables -w -t mangle -A $CHAIN_PRE -m set --match-set ${SET_NAME}6 dst -m conntrack --ctstate NEW -j MARK --set-mark ${MARK}"
                echo "ip6tables -w -t mangle -A $CHAIN_PRE -m set --match-set ${SET_NAME}6 dst -m conntrack --ctstate NEW -j CONNMARK --save-mark"
                
                echo "ip6tables -w -t mangle -A $CHAIN_OUT -m set --match-set ${SET_NAME}6 dst -j CONNMARK --restore-mark"
                echo "ip6tables -w -t mangle -A $CHAIN_OUT -m set --match-set ${SET_NAME}6 dst -m conntrack --ctstate NEW -j MARK --set-mark ${MARK}"
                echo "ip6tables -w -t mangle -A $CHAIN_OUT -m set --match-set ${SET_NAME}6 dst -m conntrack --ctstate NEW -j CONNMARK --save-mark"
            } >> "$IPV6_APPLY"
        fi
    done < "$TMP_RULES"

    rm -f "$TMP_RULES"

    {
        echo "iptables -w -t mangle -C PREROUTING -j $CHAIN_PRE 2>/dev/null || iptables -w -t mangle -I PREROUTING -j $CHAIN_PRE"
        echo "iptables -w -t mangle -C OUTPUT     -j $CHAIN_OUT 2>/dev/null || iptables -w -t mangle -I OUTPUT     -j $CHAIN_OUT"
    } >> "$IPV4_APPLY"

    if check_ipv6; then
        {
            echo "ip6tables -w -t mangle -C PREROUTING -j $CHAIN_PRE 2>/dev/null || ip6tables -w -t mangle -I PREROUTING -j $CHAIN_PRE"
            echo "ip6tables -w -t mangle -C OUTPUT     -j $CHAIN_OUT 2>/dev/null || ip6tables -w -t mangle -I OUTPUT     -j $CHAIN_OUT"
        } >> "$IPV6_APPLY"
    fi

    chmod +x "$IPV4_APPLY"
    [ -f "$IPV6_APPLY" ] && chmod +x "$IPV6_APPLY"
}

apply_rules() {
    [ -x "$IPV4_APPLY" ] && "$IPV4_APPLY"
    [ -x "$IPV6_APPLY" ] && check_ipv6 && "$IPV6_APPLY"
    log "правила iptables/CONNMARK применены"
}

# ---------------------------------------------------------------------
# install — раскладывает init.d автозапуск и netfilter-хук
# ---------------------------------------------------------------------
install_hooks() {
    cat > "$INIT_SCRIPT" <<EOF
#!/bin/sh
ENABLED=yes
PROCS=""
PREARGS=""
ARGS="restart"
DESC="keenroute"
PATH_APP="$SELF"

case "\$1" in
    start)   "\$PATH_APP" start ;;
    stop)    "\$PATH_APP" stop ;;
    restart) "\$PATH_APP" restart ;;
    *) echo "usage: \$0 {start|stop|restart}" ;;
esac
EOF
    chmod +x "$INIT_SCRIPT"
    log "установлен $INIT_SCRIPT (автозапуск)"

    mkdir -p "$(dirname "$NETFILTER_HOOK")"
    cat > "$NETFILTER_HOOK" <<EOF
#!/bin/sh
# переустанавливает правила keenroute после того, как NDM
# перестраивает firewall (смена WAN, VPN, изменение политик и т.п.)
[ "\$table" != "mangle" ] && exit 0
if [ -x "$SELF" ]; then
    "$SELF" start >/dev/null 2>&1
fi
exit 0
EOF
    chmod +x "$NETFILTER_HOOK"
    log "установлен $NETFILTER_HOOK (авто-восстановление правил)"
}

uninstall_hooks() {
    cmd_stop

    if [ -f "$INIT_SCRIPT" ]; then
        rm -f "$INIT_SCRIPT"
        log "удален $INIT_SCRIPT (автозапуск)"
    fi

    if [ -f "$NETFILTER_HOOK" ]; then
        rm -f "$NETFILTER_HOOK"
        log "удален $NETFILTER_HOOK (netfilter-хук)"
    fi

    if [ -f "${DNSMASQ_DIR}/keenroute-ipset.conf" ]; then
        rm -f "${DNSMASQ_DIR}/keenroute-ipset.conf"
        reload_dnsmasq
        log "удален ${DNSMASQ_DIR}/keenroute-ipset.conf"
    fi

    TMP_RULES=$(mktemp)
    each_rule > "$TMP_RULES"
    while read -r SET_NAME TYPE POLICY SRC_FILE || [ -n "$SET_NAME" ]; do
        [ -n "$SET_NAME" ] || continue
        ipset destroy "$SET_NAME" 2>/dev/null || true
        if check_ipv6; then
            ipset destroy "${SET_NAME}6" 2>/dev/null || true
        fi
    done < "$TMP_RULES"
    rm -f "$TMP_RULES"

    rm -rf "$RUN_DIR"
    log "keenroute полностью удален и остановлен"
}

# ---------------------------------------------------------------------
# Основные команды
# ---------------------------------------------------------------------
cmd_start() {
    check_dependencies
    create_ipsets
    fill_cidr_sets
    generate_dnsmasq_conf
    reload_dnsmasq
    build_apply_scripts
    apply_rules
    log "keenroute запущен"
}

cmd_stop() {
    while iptables -w -t mangle -C PREROUTING -j $CHAIN_PRE 2>/dev/null; do
        iptables -w -t mangle -D PREROUTING -j $CHAIN_PRE 2>/dev/null || break
    done
    while iptables -w -t mangle -C OUTPUT -j $CHAIN_OUT 2>/dev/null; do
        iptables -w -t mangle -D OUTPUT -j $CHAIN_OUT 2>/dev/null || break
    done
    iptables  -w -t mangle -F $CHAIN_PRE 2>/dev/null || true
    iptables  -w -t mangle -F $CHAIN_OUT 2>/dev/null || true
    iptables  -w -t mangle -X $CHAIN_PRE 2>/dev/null || true
    iptables  -w -t mangle -X $CHAIN_OUT 2>/dev/null || true

    if check_ipv6; then
        while ip6tables -w -t mangle -C PREROUTING -j $CHAIN_PRE 2>/dev/null; do
            ip6tables -w -t mangle -D PREROUTING -j $CHAIN_PRE 2>/dev/null || break
        done
        while ip6tables -w -t mangle -C OUTPUT -j $CHAIN_OUT 2>/dev/null; do
            ip6tables -w -t mangle -D OUTPUT -j $CHAIN_OUT 2>/dev/null || break
        done
        ip6tables -w -t mangle -F $CHAIN_PRE 2>/dev/null || true
        ip6tables -w -t mangle -F $CHAIN_OUT 2>/dev/null || true
        ip6tables -w -t mangle -X $CHAIN_PRE 2>/dev/null || true
        ip6tables -w -t mangle -X $CHAIN_OUT 2>/dev/null || true
    fi
    log "keenroute остановлен, правила сняты"
}

cmd_status() {
    echo "--- ipsets ---"
    TMP_RULES=$(mktemp)
    each_rule > "$TMP_RULES"

    while read -r SET_NAME TYPE POLICY SRC_FILE || [ -n "$SET_NAME" ]; do
        [ -n "$SET_NAME" ] || continue
        echo "[$SET_NAME] политика=$POLICY тип=$TYPE"
        ipset list "$SET_NAME" 2>/dev/null | grep -c '^[0-9a-fA-F]' | xargs echo "  IPv4 адресов:"
        if check_ipv6; then
            ipset list "${SET_NAME}6" 2>/dev/null | grep -c '^[0-9a-fA-F]' | xargs echo "  IPv6 адресов:"
        fi
    done < "$TMP_RULES"
    rm -f "$TMP_RULES"

    echo "--- правила mangle (v4) ---"
    iptables -w -t mangle -L $CHAIN_PRE -n -v 2>/dev/null || echo "(не запущено)"
}

case "${1:-}" in
    install)   install_hooks ;;
    uninstall) uninstall_hooks ;;
    start)     cmd_start ;;
    stop)      cmd_stop ;;
    restart)   cmd_stop; cmd_start ;;
    status)    cmd_status ;;
    *)
        cat <<EOF
Использование: $0 {install|uninstall|start|stop|restart|status}

  install    — разложить init.d автозапуск и netfilter-хук
  uninstall  — снять правила, удалить автозапуск, хук NDM и конфиг dnsmasq
  start      — создать ipset, наполнить, применить маркировку и роутинг
  stop       — снять все правила iptables и вернуть маршрутизацию по умолчанию
  restart    — stop + start
  status     — показать текущее состояние ipset и iptables

Перед первым запуском отредактируйте:
  $CONF_FILE
  ${BASE_DIR}/lists/*.list
EOF
        ;;
esac

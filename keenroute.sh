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
#      Пересоздавать это скриптом ненадёжно — недокументированный
#      формат RCI может отличаться между прошивками.
#
#   2) Этот скрипт узнаёт fwmark созданной политики через локальный
#      RCI (127.0.0.1:79 — доступен без авторизации только если
#      скрипт выполняется локально на самом роутере), создаёт ipset
#      с адресами нужных доменов/подсетей и через iptables/CONNMARK
#      направляет трафик на эти адреса с тем же fwmark, что и у
#      политики — дальше пакет летит по правилам, которые уже
#      настроены в "Приоритеты подключений".
#
#  ТРЕБОВАНИЯ:
#   - Entware на роутере (opkg install iptables ipset curl jq dnsmasq-full)
#   - dnsmasq из Entware как локальный резолвер (для авто-пополнения
#     ipset при резолве доменов). Если резолвинг у вас через AdGuard
#     Home — см. блок AGH_MODE ниже, вариант через ipset-file AGH.
#
#  УСТАНОВКА:
#   1. Скопируйте файл на роутер, например в /opt/etc/keenroute/keenroute.sh
#   2. chmod +x /opt/etc/keenroute/keenroute.sh
#   3. Отредактируйте секцию CONFIG ниже (или вынесенный keenroute.conf)
#   4. /opt/etc/keenroute/keenroute.sh install   — разложит init.d и hook
#   5. /opt/etc/keenroute/keenroute.sh start
#   
#   opkg install iptables ipset curl jq dnsmasq-full
#   mkdir -p /opt/etc/keenroute
#   # скопировать keenroute.sh сюда
#   chmod +x /opt/etc/keenroute/keenroute.sh
#   /opt/etc/keenroute/keenroute.sh          # создаст keenroute.conf и списки по умолчанию
#   nano /opt/etc/keenroute/keenroute.conf   # указать имя политики и списки доменов/подсетей
#   /opt/etc/keenroute/keenroute.sh install
#   /opt/etc/keenroute/keenroute.sh start
#   /opt/etc/keenroute/keenroute.sh status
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
#   ИМЯ_НАБОРА — имя ipset, латиницей, без пробелов
#   ТИП        — domains (список доменов) | cidr (список подсетей CIDR)
#   ПОЛИТИКА   — точное имя (description) политики доступа Keenetic,
#                созданной в "Приоритеты подключений"
#   ИСТОЧНИК   — путь к файлу со списком (по одному значению в строке,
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
# Получение fwmark политики через локальный RCI
# ---------------------------------------------------------------------
get_policy_mark() {
    POLICY_NAME="$1"
    MARK=$(curl -s "http://127.0.0.1:79/rci/show/ip/policy" \
        | jq -r --arg name "$POLICY_NAME" \
          '.[] | select(.description==$name) | .mark' \
        | head -n1)
    if [ -z "${MARK:-}" ] || [ "$MARK" = "null" ]; then
        die "политика доступа '$POLICY_NAME' не найдена. Создайте её в Интернет -> Приоритеты подключений -> Политики доступа."
    fi
    echo "$MARK"
}

# ---------------------------------------------------------------------
# Разбор keenroute.conf, пропуская комментарии/пустые строки
# ---------------------------------------------------------------------
each_rule() {
    grep -Ev '^\s*(#|$)' "$CONF_FILE"
}

# ---------------------------------------------------------------------
# Создание ipset-ов
# ---------------------------------------------------------------------
create_ipsets() {
    each_rule | while read -r SET_NAME TYPE POLICY SRC_FILE; do
        case "$TYPE" in
            domains)
                ipset create "$SET_NAME"  hash:ip timeout 86400 -exist
                ipset create "${SET_NAME}6" hash:ip timeout 86400 family inet6 -exist
                ;;
            cidr)
                ipset create "$SET_NAME"  hash:net -exist
                ipset create "${SET_NAME}6" hash:net family inet6 -exist
                ;;
            *)
                log "неизвестный тип '$TYPE' для набора $SET_NAME, пропуск"
                ;;
        esac
    done
}

# ---------------------------------------------------------------------
# Наполнение ipset для правил типа cidr (статические подсети)
# ---------------------------------------------------------------------
fill_cidr_sets() {
    each_rule | while read -r SET_NAME TYPE POLICY SRC_FILE; do
        [ "$TYPE" = "cidr" ] || continue
        [ -f "$SRC_FILE" ] || { log "нет файла $SRC_FILE, пропуск"; continue; }
        grep -Ev '^\s*(#|$)' "$SRC_FILE" | while read -r NET; do
            case "$NET" in
                *:*) ipset add "${SET_NAME}6" "$NET" -exist ;;
                *)   ipset add "$SET_NAME"    "$NET" -exist ;;
            esac
        done
    done
}

# ---------------------------------------------------------------------
# Генерация конфигурации dnsmasq: ipset=/domain1/domain2/имя_набора
# При резолве домена dnsmasq сам добавит полученный IP в ipset
# ---------------------------------------------------------------------
generate_dnsmasq_conf() {
    mkdir -p "$DNSMASQ_DIR"
    OUT="${DNSMASQ_DIR}/keenroute-ipset.conf"
    : > "$OUT"
    each_rule | while read -r SET_NAME TYPE POLICY SRC_FILE; do
        [ "$TYPE" = "domains" ] || continue
        [ -f "$SRC_FILE" ] || { log "нет файла $SRC_FILE, пропуск"; continue; }
        DOMAINS=$(grep -Ev '^\s*(#|$)' "$SRC_FILE" | tr '\n' '/' | sed 's#/$##')
        [ -n "$DOMAINS" ] || continue
        echo "ipset=/${DOMAINS}/${SET_NAME},${SET_NAME}6" >> "$OUT"
    done
    log "сгенерирован $OUT"
}

reload_dnsmasq() {
    if [ -x /opt/etc/init.d/S56dnsmasq ]; then
        /opt/etc/init.d/S56dnsmasq restart >/dev/null 2>&1 || true
    else
        log "ВНИМАНИЕ: Entware dnsmasq не найден. Автопополнение ipset по доменам работать не будет."
        log "Либо установите: opkg install dnsmasq-full, либо настройте домены через AdGuard Home ipset-file."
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

    {
        echo "#!/bin/sh"
        echo "ip6tables -w -t mangle -N $CHAIN_PRE 2>/dev/null || ip6tables -w -t mangle -F $CHAIN_PRE"
        echo "ip6tables -w -t mangle -N $CHAIN_OUT 2>/dev/null || ip6tables -w -t mangle -F $CHAIN_OUT"
    } > "$IPV6_APPLY"

    each_rule | while read -r SET_NAME TYPE POLICY SRC_FILE; do
        MARK=$(get_policy_mark "$POLICY")
        {
            echo "iptables -w -t mangle -A $CHAIN_PRE -m set --match-set $SET_NAME dst -m conntrack --ctstate NEW -j CONNMARK --set-mark 0x${MARK}"
            echo "iptables -w -t mangle -A $CHAIN_OUT -m set --match-set $SET_NAME dst -m conntrack --ctstate NEW -j CONNMARK --set-mark 0x${MARK}"
        } >> "$IPV4_APPLY"
        {
            echo "ip6tables -w -t mangle -A $CHAIN_PRE -m set --match-set ${SET_NAME}6 dst -m conntrack --ctstate NEW -j CONNMARK --set-mark 0x${MARK}"
            echo "ip6tables -w -t mangle -A $CHAIN_OUT -m set --match-set ${SET_NAME}6 dst -m conntrack --ctstate NEW -j CONNMARK --set-mark 0x${MARK}"
        } >> "$IPV6_APPLY"
    done

    {
        echo "iptables -w -t mangle -A $CHAIN_PRE -j CONNMARK --restore-mark"
        echo "iptables -w -t mangle -A $CHAIN_OUT -j CONNMARK --restore-mark"
        echo "iptables -w -t mangle -C PREROUTING -j $CHAIN_PRE 2>/dev/null || iptables -w -t mangle -I PREROUTING -j $CHAIN_PRE"
        echo "iptables -w -t mangle -C OUTPUT     -j $CHAIN_OUT 2>/dev/null || iptables -w -t mangle -I OUTPUT     -j $CHAIN_OUT"
    } >> "$IPV4_APPLY"

    {
        echo "ip6tables -w -t mangle -A $CHAIN_PRE -j CONNMARK --restore-mark"
        echo "ip6tables -w -t mangle -A $CHAIN_OUT -j CONNMARK --restore-mark"
        echo "ip6tables -w -t mangle -C PREROUTING -j $CHAIN_PRE 2>/dev/null || ip6tables -w -t mangle -I PREROUTING -j $CHAIN_PRE"
        echo "ip6tables -w -t mangle -C OUTPUT     -j $CHAIN_OUT 2>/dev/null || ip6tables -w -t mangle -I OUTPUT     -j $CHAIN_OUT"
    } >> "$IPV6_APPLY"

    chmod +x "$IPV4_APPLY" "$IPV6_APPLY"
}

apply_rules() {
    "$IPV4_APPLY"
    "$IPV6_APPLY"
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
$IPV4_APPLY >/dev/null 2>&1
$IPV6_APPLY >/dev/null 2>&1
exit 0
EOF
    chmod +x "$NETFILTER_HOOK"
    log "установлен $NETFILTER_HOOK (авто-восстановление правил)"
}

# ---------------------------------------------------------------------
# Основные команды
# ---------------------------------------------------------------------
cmd_start() {
    create_ipsets
    fill_cidr_sets
    generate_dnsmasq_conf
    reload_dnsmasq
    build_apply_scripts
    apply_rules
    log "keenroute запущен"
}

cmd_stop() {
    iptables  -w -t mangle -D PREROUTING -j $CHAIN_PRE 2>/dev/null || true
    iptables  -w -t mangle -D OUTPUT     -j $CHAIN_OUT 2>/dev/null || true
    iptables  -w -t mangle -F $CHAIN_PRE 2>/dev/null || true
    iptables  -w -t mangle -F $CHAIN_OUT 2>/dev/null || true
    iptables  -w -t mangle -X $CHAIN_PRE 2>/dev/null || true
    iptables  -w -t mangle -X $CHAIN_OUT 2>/dev/null || true
    ip6tables -w -t mangle -D PREROUTING -j $CHAIN_PRE 2>/dev/null || true
    ip6tables -w -t mangle -D OUTPUT     -j $CHAIN_OUT 2>/dev/null || true
    ip6tables -w -t mangle -F $CHAIN_PRE 2>/dev/null || true
    ip6tables -w -t mangle -F $CHAIN_OUT 2>/dev/null || true
    ip6tables -w -t mangle -X $CHAIN_PRE 2>/dev/null || true
    ip6tables -w -t mangle -X $CHAIN_OUT 2>/dev/null || true
    log "keenroute остановлен, правила сняты"
}

cmd_status() {
    echo "--- ipsets ---"
    each_rule | while read -r SET_NAME TYPE POLICY SRC_FILE; do
        echo "[$SET_NAME] политика=$POLICY тип=$TYPE"
        ipset list "$SET_NAME"  2>/dev/null | grep -c '^[0-9a-fA-F]' | xargs echo "  IPv4 адресов:"
        ipset list "${SET_NAME}6" 2>/dev/null | grep -c '^[0-9a-fA-F]' | xargs echo "  IPv6 адресов:"
    done
    echo "--- правила mangle (v4) ---"
    iptables -w -t mangle -L $CHAIN_PRE -n -v 2>/dev/null || echo "(не запущено)"
}

case "${1:-}" in
    install) install_hooks ;;
    start)   cmd_start ;;
    stop)    cmd_stop ;;
    restart) cmd_stop; cmd_start ;;
    status)  cmd_status ;;
    *)
        cat <<EOF
Использование: $0 {install|start|stop|restart|status}

  install  — разложить init.d автозапуск и netfilter-хук
  start    — создать ipset, наполнить, применить маркировку и роутинг
  stop     — снять все правила
  restart  — stop + start
  status   — показать текущее состояние ipset и iptables

Перед первым запуском отредактируйте:
  $CONF_FILE
  ${BASE_DIR}/lists/*.list
EOF
        ;;
esac

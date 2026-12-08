#!/usr/bin/env bash
# =============================================================================
#  Prvt-VPN Server  –  eigener WireGuard-VPN-Server (Debian / Ubuntu / Raspberry Pi OS)
#
#  Befehle:
#    install     [--port N] [--dns recursive|quad9] [--subnet4 10.X.Y]
#                [--input-firewall | --no-input-firewall]   (Standard: automatisch)
#    add-peer    NAME (--pubkey KEY | --generate) [--endpoint HOST] [--replace] [--machine]
#    provision   NAME --pubkey KEY [install-Optionen]   (install + add-peer --replace --machine;
#                                                        wird vom Windows-Programm benutzt)
#    remove-peer NAME
#    list
#    status
#    uninstall   --yes
#
#  Sicherheit:
#    * Nur bewährte Kryptografie: WireGuard (Curve25519, ChaCha20-Poly1305, BLAKE2s)
#      plus Pre-Shared-Key pro Gerät (zusätzlicher Schutz gegen künftige Quantenrechner).
#    * Firewall (nftables): eingehend nur SSH, VPN-Port und DNS aus dem Tunnel.
#    * Eigener DNS-Resolver (unbound) mit DNSSEC, ohne Query-Logging.
#    * Geräte im VPN können sich gegenseitig NICHT erreichen (Client-Isolation).
#    * Keine Protokollierung von Verbindungen durch dieses Skript.
# =============================================================================
set -Eeuo pipefail
umask 077

readonly PRVTVPN_VERSION="1.0.0"
readonly WG_IF="prvtvpn"
readonly STATE_DIR="/etc/prvtvpn"
readonly PEER_DIR="$STATE_DIR/peers"
readonly SETTINGS_FILE="$STATE_DIR/settings.env"
readonly NFT_FILE="$STATE_DIR/firewall.nft"
readonly HOOK_FILE="$STATE_DIR/hooks.sh"
readonly LOCK_FILE="$STATE_DIR/.lock"
readonly WG_DIR="/etc/wireguard"
readonly WG_CONF="$WG_DIR/$WG_IF.conf"
readonly UNBOUND_CONF="/etc/unbound/unbound.conf.d/prvtvpn.conf"
readonly SYSCTL_FILE="/etc/sysctl.d/99-prvtvpn.conf"
readonly AUTOUPD_FILE="/etc/apt/apt.conf.d/21prvtvpn-auto-upgrades"

# Maschinenlesbare Ausgabe geht auf FD 3 (ursprüngliches stdout),
# alle Meldungen und Paketmanager-Ausgaben auf stderr.
exec 3>&1 1>&2

# ----------------------------------------------------------------------------- Hilfsfunktionen
c_red=$'\e[31m'; c_grn=$'\e[32m'; c_yel=$'\e[33m'; c_off=$'\e[0m'
if [[ ! -t 2 ]]; then c_red=""; c_grn=""; c_yel=""; c_off=""; fi

log()  { printf '%s[prvt-vpn]%s %s\n' "$c_grn" "$c_off" "$*"; }
warn() { printf '%s[prvt-vpn] WARNUNG:%s %s\n' "$c_yel" "$c_off" "$*"; }
die()  { printf '%s[prvt-vpn] FEHLER:%s %s\n' "$c_red" "$c_off" "$*"; exit 1; }
on_err() { printf '%s[prvt-vpn] FEHLER:%s Befehl fehlgeschlagen (Zeile %s): %s\n' "$c_red" "$c_off" "$1" "$2"; exit 1; }
trap 'on_err "$LINENO" "$BASH_COMMAND"' ERR

have() { command -v "$1" >/dev/null 2>&1; }

ufw_active() {
    have ufw || return 1
    local st; st="$(ufw status 2>/dev/null || true)"
    [[ "$st" == *"Status: active"* ]]
}

conf_checksum() {
    local f
    for f in "$WG_CONF" "$NFT_FILE" "$HOOK_FILE" "$UNBOUND_CONF"; do
        if [[ -f "$f" ]]; then cat "$f"; fi
    done | sha256sum | awk '{print $1}'
}

# Läuft systemd? (In Test-Containern nicht – dann wird direkt gestartet.)
use_systemd() {
    [[ "${PRVTVPN_NO_SYSTEMD:-0}" != "1" ]] && [[ -d /run/systemd/system ]]
}

need_root() {
    [[ "$(id -u)" -eq 0 ]] || die "Bitte als root ausführen (z. B. mit sudo)."
}

lock() {
    mkdir -p "$STATE_DIR"
    chmod 700 "$STATE_DIR"
    exec 9>"$LOCK_FILE"
    flock -w 120 9 || die "Ein anderer Prvt-VPN-Vorgang läuft gerade."
}

# ----------------------------------------------------------------------------- Validierung
valid_name()   { [[ "$1" =~ ^[A-Za-z0-9_-]{1,32}$ ]]; }
valid_key()    { [[ "$1" =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw480]=$ ]]; }
valid_port()   { [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }
valid_subnet4(){
    [[ "$1" =~ ^10\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    (( 10#${BASH_REMATCH[1]} <= 255 && 10#${BASH_REMATCH[2]} <= 255 ))
}
valid_host()   { [[ "$1" =~ ^[A-Za-z0-9.:_-]{1,253}$ ]]; }

# ----------------------------------------------------------------------------- Einstellungen
# Format: KEY=VALUE, wird strikt geparst (nicht per "source" ausgeführt).
declare -A CFG=()
load_settings() {
    [[ -f "$SETTINGS_FILE" ]] || return 1
    local line key val
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ -z "$line" || "$line" == \#* ]] && continue
        if [[ "$line" =~ ^([A-Z0-9_]+)=([A-Za-z0-9:./_,-]*)$ ]]; then
            key="${BASH_REMATCH[1]}"; val="${BASH_REMATCH[2]}"
            CFG[$key]="$val"
        else
            die "Ungültige Zeile in $SETTINGS_FILE: $line"
        fi
    done < "$SETTINGS_FILE"
    return 0
}

save_settings() {
    local tmp
    tmp="$(mktemp "$STATE_DIR/.settings.XXXXXX")"
    {
        echo "# Prvt-VPN Einstellungen (automatisch erzeugt)"
        local k
        for k in $(printf '%s\n' "${!CFG[@]}" | sort); do
            echo "$k=${CFG[$k]}"
        done
    } > "$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$SETTINGS_FILE"
}

require_installed() {
    load_settings || die "Prvt-VPN ist noch nicht installiert. Zuerst: $0 install"
    [[ -f "$STATE_DIR/server.key" ]] || die "Server-Schlüssel fehlt – bitte '$0 install' erneut ausführen."
}

net4()  { echo "${CFG[SUBNET4]}"; }              # z. B. 10.86.0
net6()  { echo "${CFG[SUBNET6]}"; }              # z. B. fd12:3456:789a:1::
srv4()  { echo "$(net4).1"; }
srv6()  { echo "$(net6)1"; }

# ----------------------------------------------------------------------------- Systemerkennung
# Liest ein Feld aus /etc/os-release, ohne die Datei auszuführen.
os_release_field() {
    awk -F= -v k="$1" '$1==k { print $2; exit }' /etc/os-release | tr -d "\"'"
}

check_os() {
    [[ -r /etc/os-release ]] || die "Unbekanntes Betriebssystem."
    local id like
    id="$(os_release_field ID)"
    like="$(os_release_field ID_LIKE)"
    case "$id $like" in
        *debian*|*ubuntu*|*raspbian*) ;;
        *) [[ "${PRVTVPN_FORCE_OS:-0}" == "1" ]] || die "Nur Debian, Ubuntu und Raspberry Pi OS werden unterstützt (gefunden: $id)." ;;
    esac
}

ssh_ports() {
    local ports=()
    if have sshd; then
        while read -r p; do [[ -n "$p" ]] && ports+=("$p"); done \
            < <(sshd -T 2>/dev/null | awk '$1=="port"{print $2}' || true)
    fi
    # Port der aktuellen SSH-Sitzung immer erlauben (Schutz vor Aussperren).
    if [[ -n "${SSH_CONNECTION:-}" ]]; then
        ports+=("$(awk '{print $4}' <<<"$SSH_CONNECTION")")
    fi
    [[ ${#ports[@]} -eq 0 ]] && ports=(22)
    printf '%s\n' "${ports[@]}" | grep -E '^[0-9]+$' | sort -un | paste -sd, -
}

# Listet öffentlich erreichbare Dienste, die NICHT zu SSH/Prvt-VPN gehören,
# z. B. Coolify, Docker-Container, Webserver. Ausgabe: "tcp/80 tcp/443 docker ..."
other_services() {
    local found=() ssh=",${CFG[SSH_PORTS]:-22},"
    if have ss; then
        local proto local_addr addr port
        while read -r proto local_addr; do
            port="${local_addr##*:}"
            addr="${local_addr%:*}"
            [[ "$port" =~ ^[0-9]+$ ]] || continue
            case "$addr" in 127.*|"[::1]"|*%lo|"[::ffff:127."*) continue ;; esac
            if [[ "$proto" == "tcp" && "$ssh" == *",$port,"* ]]; then continue; fi
            if [[ "$proto" == "udp" ]]; then
                case "$port" in 68|546|"${CFG[PORT]:-51820}") continue ;; esac
                [[ "$addr" == "$(srv4)" || "$addr" == "[$(srv6)]" ]] && continue
            fi
            found+=("$proto/$port")
        done < <( (ss -H -lntu 2>/dev/null || true) | awk '{print $1, $5}')
    fi
    if have docker || [[ -S /var/run/docker.sock ]]; then found+=("docker"); fi
    if [[ -d /data/coolify ]]; then found+=("coolify"); fi
    if [[ ${#found[@]} -gt 0 ]]; then
        printf '%s\n' "${found[@]}" | sort -u | paste -sd' ' -
    fi
    return 0
}

default_iface() {
    (ip -4 route show default 2>/dev/null || true) | awk '!d {for(i=1;i<NF;i++) if($i=="dev"){print $(i+1); d=1; break}}'
}

random_ula() {
    # RFC 4193: zufällige 40-Bit-Global-ID -> fdXX:XXXX:XXXX:1::/64
    local h
    h="$(od -An -N5 -tx1 /dev/urandom | tr -d ' \n')"
    printf 'fd%s:%s:%s:1::' "${h:0:2}" "${h:2:4}" "${h:6:4}"
}

# ----------------------------------------------------------------------------- Installation
install_packages() {
    log "Installiere Pakete (wireguard-tools, nftables, unbound, unattended-upgrades) ..."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -q
    apt-get install -y -q --no-install-recommends \
        wireguard-tools nftables unbound dns-root-data unattended-upgrades \
        iproute2 ca-certificates procps
    apt-get install -y -q --no-install-recommends qrencode || warn "qrencode nicht verfügbar (nur für QR-Codes nötig)."
    have wg   || die "wireguard-tools konnte nicht installiert werden."
    have nft  || die "nftables konnte nicht installiert werden."
    have unbound || die "unbound konnte nicht installiert werden."
}

enable_auto_updates() {
    cat > "$AUTOUPD_FILE" <<'EOF'
// Prvt-VPN: automatische Sicherheitsupdates
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
    chmod 644 "$AUTOUPD_FILE"
}

write_sysctl() {
    {
        echo "# Prvt-VPN: Weiterleitung für VPN-Clients"
        echo "net.ipv4.ip_forward = 1"
        echo "net.ipv6.conf.all.forwarding = 1"
        # Mit aktivierter IPv6-Weiterleitung ignoriert der Kernel sonst Router
        # Advertisements -> der Server verlöre seine IPv6-Route.
        local wan
        wan="$(default_iface || true)"
        if [[ -n "$wan" && -r "/proc/sys/net/ipv6/conf/$wan/accept_ra" ]] \
           && [[ "$(cat "/proc/sys/net/ipv6/conf/$wan/accept_ra")" == "1" ]]; then
            echo "net.ipv6.conf.$wan.accept_ra = 2"
        fi
    } > "$SYSCTL_FILE"
    chmod 644 "$SYSCTL_FILE"
    sysctl -q -p "$SYSCTL_FILE" || warn "sysctl konnte nicht gesetzt werden (Container?)."
}

# DNSSEC-Vertrauensanker bereitstellen (wird sonst erst beim ersten systemd-Start angelegt).
ensure_trust_anchor() {
    local key=/var/lib/unbound/root.key
    [[ -s "$key" ]] && return 0
    mkdir -p /var/lib/unbound
    if [[ -s /usr/share/dns/root.key ]]; then
        cp /usr/share/dns/root.key "$key"
    elif have unbound-anchor; then
        unbound-anchor -a "$key" >/dev/null 2>&1 || true
    fi
    [[ -s "$key" ]] || die "DNSSEC-Vertrauensanker fehlt (Paket dns-root-data)."
    chown -R unbound: /var/lib/unbound 2>/dev/null || true
    chmod 644 "$key"
}

write_unbound() {
    local dns_mode="${CFG[DNS]}"
    mkdir -p "$(dirname "$UNBOUND_CONF")"
    {
        cat <<EOF
# Prvt-VPN: privater DNS-Resolver – nur aus dem VPN erreichbar, ohne Query-Logs.
server:
    interface: $(srv4)
    interface: $(srv6)
    port: 53
    ip-freebind: yes
    access-control: 0.0.0.0/0 refuse
    access-control: ::/0 refuse
    access-control: $(net4).0/24 allow
    access-control: $(net6)/64 allow
    hide-identity: yes
    hide-version: yes
    harden-glue: yes
    harden-dnssec-stripped: yes
    harden-below-nxdomain: yes
    qname-minimisation: yes
    aggressive-nsec: yes
    prefetch: yes
    verbosity: 0
    log-queries: no
    log-replies: no
    log-servfail: no
    # Schutz vor DNS-Rebinding: interne Adressen nicht aus öffentlichen Antworten
    private-address: 10.0.0.0/8
    private-address: 172.16.0.0/12
    private-address: 192.168.0.0/16
    private-address: 169.254.0.0/16
    private-address: fd00::/8
    private-address: fe80::/10
EOF
        if [[ "$dns_mode" == "quad9" ]]; then
            cat <<'EOF'
    tls-cert-bundle: /etc/ssl/certs/ca-certificates.crt

# Anfragen verschlüsselt (DNS-over-TLS) an Quad9 weiterleiten
forward-zone:
    name: "."
    forward-tls-upstream: yes
    forward-addr: 9.9.9.9@853#dns.quad9.net
    forward-addr: 149.112.112.112@853#dns.quad9.net
    forward-addr: 2620:fe::fe@853#dns.quad9.net
    forward-addr: 2620:fe::9@853#dns.quad9.net
EOF
        fi
    } > "$UNBOUND_CONF"
    chmod 644 "$UNBOUND_CONF"
    ensure_trust_anchor
    if have unbound-checkconf; then
        local chk
        chk="$(unbound-checkconf 2>&1)" || die "unbound-Konfiguration ist ungültig: $chk"
    fi
    # Debian: verhindert, dass unbound sich als System-Resolver (127.0.0.1) einträgt,
    # obwohl er dort gar nicht lauscht.
    if use_systemd; then
        systemctl disable --now unbound-resolvconf.service >/dev/null 2>&1 || true
    fi
    if have resolvconf; then resolvconf -d lo.unbound >/dev/null 2>&1 || true; fi
}

write_firewall() {
    local port="${CFG[PORT]}" ssh="${CFG[SSH_PORTS]}"
    {
        echo "# Prvt-VPN Firewall (automatisch erzeugt) – geladen beim Start des Tunnels"
        echo "table inet prvtvpn"
        echo "delete table inet prvtvpn"
        echo "table inet prvtvpn {"
        if [[ "${CFG[INPUT_FIREWALL]}" == "1" ]]; then
            cat <<EOF
    chain input {
        type filter hook input priority filter - 5; policy drop;
        iif "lo" accept
        ct state established,related accept
        ct state invalid drop
        meta l4proto 1 accept comment "ICMP"
        meta l4proto 58 accept comment "ICMPv6 (u. a. Neighbor Discovery)"
        udp dport { 68, 546 } accept comment "DHCP-Client des Servers"
        udp dport $port accept comment "WireGuard"
        tcp dport { $ssh } ct state new limit rate 15/minute burst 30 packets accept comment "SSH"
        iifname "$WG_IF" udp dport 53 accept comment "DNS aus dem VPN"
        iifname "$WG_IF" tcp dport 53 accept comment "DNS aus dem VPN"
    }
EOF
        fi
        cat <<EOF
    chain forward {
        type filter hook forward priority filter - 5; policy accept;
        iifname "$WG_IF" oifname "$WG_IF" drop comment "Client-Isolation"
        iifname "$WG_IF" ct status dnat accept comment "Veröffentlichte Ports (z. B. eigene Webseiten) erlauben"
        iifname "$WG_IF" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16 } drop comment "Interne Netze/Docker/Cloud-Metadaten sperren"
        iifname "$WG_IF" ip6 daddr { fc00::/7, fe80::/10 } drop comment "Interne IPv6-Netze sperren"
        iifname "$WG_IF" accept
        oifname "$WG_IF" ct state established,related accept
        oifname "$WG_IF" drop comment "Keine eingehenden Verbindungen zu Clients"
    }
    chain mss {
        type filter hook forward priority mangle; policy accept;
        tcp flags syn tcp option maxseg size set rt mtu
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip saddr $(net4).0/24 oifname != "$WG_IF" masquerade
        ip6 saddr $(net6)/64 oifname != "$WG_IF" masquerade
    }
}
EOF
    } > "$NFT_FILE"
    chmod 600 "$NFT_FILE"
    local chk
    chk="$(nft -c -f "$NFT_FILE" 2>&1)" || die "Firewall-Regeln sind ungültig: $chk"
}

write_hooks() {
    cat > "$HOOK_FILE" <<EOF
#!/bin/sh
# Prvt-VPN: wird von wg-quick beim Starten/Stoppen des Tunnels aufgerufen.
set -u
IF="$WG_IF"
case "\${1:-}" in
  up)
    nft -f "$NFT_FILE"
    # Docker setzt die FORWARD-Policy auf DROP – VPN-Verkehr explizit erlauben.
    if command -v iptables >/dev/null 2>&1 && iptables -n -L DOCKER-USER >/dev/null 2>&1; then
        iptables -I DOCKER-USER -i "\$IF" -j ACCEPT
        iptables -I DOCKER-USER -o "\$IF" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
    fi
    ;;
  down)
    nft delete table inet prvtvpn 2>/dev/null || true
    if command -v iptables >/dev/null 2>&1 && iptables -n -L DOCKER-USER >/dev/null 2>&1; then
        iptables -D DOCKER-USER -i "\$IF" -j ACCEPT 2>/dev/null || true
        iptables -D DOCKER-USER -o "\$IF" -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || true
    fi
    ;;
esac
exit 0
EOF
    chmod 700 "$HOOK_FILE"
}

write_wg_conf() {
    mkdir -p "$WG_DIR"; chmod 700 "$WG_DIR"
    local tmp
    tmp="$(mktemp "$WG_DIR/.$WG_IF.XXXXXX")"
    {
        echo "# Prvt-VPN – automatisch erzeugt. Nicht von Hand bearbeiten,"
        echo "# Geräte bitte mit 'prvt-vpn-server.sh add-peer/remove-peer' verwalten."
        echo "[Interface]"
        echo "Address = $(srv4)/24, $(srv6)/64"
        echo "ListenPort = ${CFG[PORT]}"
        echo "PrivateKey = $(cat "$STATE_DIR/server.key")"
        echo "SaveConfig = false"
        echo "PostUp = $HOOK_FILE up"
        echo "PostDown = $HOOK_FILE down"
        local f
        shopt -s nullglob
        for f in "$PEER_DIR"/*.peer; do
            echo
            cat "$f"
        done
        shopt -u nullglob
    } > "$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$WG_CONF"
}

iface_up() { ip link show dev "$WG_IF" >/dev/null 2>&1; }

apply_wg() {
    # Übernimmt Änderungen an Geräten ohne Verbindungsabbruch.
    if iface_up; then
        wg syncconf "$WG_IF" <(wg-quick strip "$WG_IF")
    fi
}

unbound_running_nosystemd() {
    local pid
    pid="$(cat /run/unbound.pid 2>/dev/null || true)"
    [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null
}

# start_services CHANGED  (CHANGED=1: Konfiguration geändert -> Dienste neu starten;
#                          CHANGED=0: nur sicherstellen, dass alles läuft – ohne
#                          bestehende Verbindungen anderer Geräte zu unterbrechen)
start_services() {
    local changed="$1"
    if use_systemd; then
        systemctl enable unbound >/dev/null 2>&1 || true
        if [[ "$changed" == "1" ]] || ! systemctl is-active --quiet unbound; then
            systemctl restart unbound
        fi
        systemctl enable "wg-quick@$WG_IF" >/dev/null 2>&1
        if systemctl is-active --quiet "wg-quick@$WG_IF"; then
            [[ "$changed" == "1" ]] && systemctl restart "wg-quick@$WG_IF"
        else
            if iface_up; then wg-quick down "$WG_IF" || true; fi
            systemctl start "wg-quick@$WG_IF"
        fi
    else
        if [[ "$changed" == "1" ]] || ! iface_up; then
            if iface_up; then wg-quick down "$WG_IF" || true; fi
            wg-quick up "$WG_IF"
        fi
        if [[ "$changed" == "1" ]] || ! unbound_running_nosystemd; then
            if unbound_running_nosystemd; then
                kill "$(cat /run/unbound.pid)" || true
                sleep 1
            fi
            unbound -c /etc/unbound/unbound.conf </dev/null >/dev/null 2>&1 3>&- 9>&-
        fi
    fi
}

configure_ufw() {
    if ufw_active; then
        log "ufw ist aktiv – ergänze Regeln für das VPN."
        ufw allow "${CFG[PORT]}/udp" comment "Prvt-VPN" >/dev/null
        ufw allow in on "$WG_IF" to any port 53 comment "Prvt-VPN DNS" >/dev/null
        ufw route allow in on "$WG_IF" comment "Prvt-VPN" >/dev/null
    fi
}

self_test() {
    local ok=1
    iface_up || { warn "Tunnel-Interface $WG_IF ist nicht aktiv."; ok=0; }
    nft list table inet prvtvpn >/dev/null 2>&1 || { warn "Firewall-Tabelle fehlt."; ok=0; }
    [[ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo 0)" == "1" ]] || { warn "IPv4-Weiterleitung ist aus."; ok=0; }
    if have ss; then
        local i listening=0
        for i in 1 2 3 4 5; do
            if [[ "$(ss -lnu 2>/dev/null || true)" == *"$(srv4):53"* ]]; then listening=1; break; fi
            sleep 1
        done
        [[ $listening -eq 1 ]] || { warn "DNS-Resolver lauscht (noch) nicht auf $(srv4)."; ok=0; }
    fi
    if [[ $ok -eq 1 ]]; then log "Selbsttest erfolgreich."; else warn "Selbsttest mit Warnungen – siehe oben."; fi
}

cmd_install() {
    local port="" dns="" sub4="" input_fw=""
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --port) port="${2:-}"; shift 2 ;;
            --dns) dns="${2:-}"; shift 2 ;;
            --subnet4) sub4="${2:-}"; shift 2 ;;
            --no-input-firewall) input_fw="0"; shift ;;
            --input-firewall) input_fw="1"; shift ;;
            *) die "Unbekannte Option für install: $1" ;;
        esac
    done
    need_root; check_os; lock
    load_settings || true

    # Vorhandene Werte behalten, neue Optionen übernehmen.
    [[ -n "$port" ]] && { valid_port "$port" || die "Ungültiger Port: $port"; CFG[PORT]="$port"; }
    [[ -n "$dns" ]] && { [[ "$dns" == "recursive" || "$dns" == "quad9" ]] || die "--dns muss 'recursive' oder 'quad9' sein."; CFG[DNS]="$dns"; }
    [[ -n "$sub4" ]] && { valid_subnet4 "$sub4" || die "--subnet4 muss die Form 10.X.Y haben."; CFG[SUBNET4]="$sub4"; }
    [[ -n "$input_fw" ]] && CFG[INPUT_FIREWALL]="$input_fw"
    : "${CFG[PORT]:=51820}"
    : "${CFG[DNS]:=recursive}"
    : "${CFG[SUBNET4]:=10.86.0}"
    [[ -n "${CFG[SUBNET6]:-}" ]] || CFG[SUBNET6]="$(random_ula)"
    CFG[SSH_PORTS]="$(ssh_ports)"
    CFG[VERSION]="$PRVTVPN_VERSION"

    if [[ "${PRVTVPN_SKIP_PACKAGES:-0}" != "1" ]]; then install_packages; fi
    enable_auto_updates

    # Eingangs-Firewall: bei der ersten Installation automatisch entscheiden.
    if [[ -z "${CFG[INPUT_FIREWALL]:-}" ]]; then
        local others
        others="$(other_services)"
        if [[ -n "$others" ]]; then
            CFG[INPUT_FIREWALL]="0"
            warn "Auf diesem Server laufen weitere Dienste ($others)."
            warn "Die strenge Eingangs-Firewall wird deshalb NICHT aktiviert, damit nichts kaputtgeht."
            warn "Das VPN ist trotzdem voll geschützt. Für den Server selbst empfiehlt sich die Firewall deines Anbieters."
        else
            CFG[INPUT_FIREWALL]="1"
        fi
    fi

    mkdir -p "$PEER_DIR"; chmod 700 "$STATE_DIR" "$PEER_DIR"
    if [[ ! -s "$STATE_DIR/server.key" ]]; then
        log "Erzeuge Server-Schlüssel ..."
        wg genkey > "$STATE_DIR/server.key"
        chmod 600 "$STATE_DIR/server.key"
    fi
    wg pubkey < "$STATE_DIR/server.key" > "$STATE_DIR/server.pub"
    chmod 644 "$STATE_DIR/server.pub"
    save_settings

    local before after changed=0
    before="$(conf_checksum)"
    write_sysctl
    write_unbound
    write_firewall
    write_hooks
    write_wg_conf
    after="$(conf_checksum)"
    [[ "$before" != "$after" ]] && changed=1
    configure_ufw
    start_services "$changed"
    self_test

    if have iptables && iptables -n -L DOCKER-USER >/dev/null 2>&1; then
        warn "Docker gefunden – Regeln wurden ergänzt. Ein eigener Server nur für das VPN ist sicherer."
    fi
    log "Server bereit: Port ${CFG[PORT]}/udp, SSH-Ports ${CFG[SSH_PORTS]}, DNS-Modus ${CFG[DNS]}."
    log "WICHTIG: Falls dein Anbieter eine eigene Cloud-Firewall hat, dort UDP-Port ${CFG[PORT]} freigeben."
}

# ----------------------------------------------------------------------------- Geräte (Peers)
peer_file() { echo "$PEER_DIR/$1.peer"; }

peer_field() {  # peer_field DATEI FELD
    awk -v k="$2" -F' = ' '$1==k {print $2; exit}' "$1"
}

next_host_id() {
    local used=" " f a
    shopt -s nullglob
    for f in "$PEER_DIR"/*.peer; do
        a="$(peer_field "$f" AllowedIPs)"
        a="${a%%/*}"; used+="${a##*.} "
    done
    shopt -u nullglob
    local i
    for (( i=2; i<=254; i++ )); do
        [[ "$used" == *" $i "* ]] || { echo "$i"; return 0; }
    done
    return 1
}

pubkey_in_use() {  # pubkey_in_use KEY AUSSER_NAME
    local f
    shopt -s nullglob
    for f in "$PEER_DIR"/*.peer; do
        [[ "$(basename "$f" .peer)" == "$2" ]] && continue
        [[ "$(peer_field "$f" PublicKey)" == "$1" ]] && { shopt -u nullglob; return 0; }
    done
    shopt -u nullglob
    return 1
}

cmd_add_peer() {
    local name="" pub="" gen=0 endpoint="" replace=0 machine=0
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --pubkey) pub="${2:-}"; shift 2 ;;
            --generate) gen=1; shift ;;
            --endpoint) endpoint="${2:-}"; shift 2 ;;
            --replace) replace=1; shift ;;
            --machine) machine=1; shift ;;
            -*) die "Unbekannte Option für add-peer: $1" ;;
            *) [[ -z "$name" ]] || die "Nur ein Gerätename erlaubt."; name="$1"; shift ;;
        esac
    done
    need_root
    [[ -n "$name" ]] || die "Gerätename fehlt. Beispiel: add-peer handy --generate"
    valid_name "$name" || die "Gerätename darf nur A-Z, a-z, 0-9, _ und - enthalten (max. 32 Zeichen)."
    if [[ $gen -eq 1 && -n "$pub" ]]; then die "Entweder --pubkey oder --generate, nicht beides."; fi
    if [[ $gen -eq 0 && -z "$pub" ]]; then die "--pubkey KEY oder --generate angeben."; fi
    [[ -z "$pub" ]] || valid_key "$pub" || die "Ungültiger öffentlicher Schlüssel."
    [[ -z "$endpoint" ]] || valid_host "$endpoint" || die "Ungültiger Endpoint."
    lock
    require_installed

    local f; f="$(peer_file "$name")"
    local host_id=""
    if [[ -f "$f" ]]; then
        [[ $replace -eq 1 ]] || die "Gerät '$name' existiert bereits (zum Ersetzen: --replace)."
        local a; a="$(peer_field "$f" AllowedIPs)"; a="${a%%/*}"; host_id="${a##*.}"
    fi
    [[ -n "$host_id" ]] || host_id="$(next_host_id)" || die "Keine freien Adressen mehr (max. 253 Geräte)."

    local priv=""
    if [[ $gen -eq 1 ]]; then
        priv="$(wg genkey)"
        pub="$(wg pubkey <<<"$priv")"
    fi
    if pubkey_in_use "$pub" "$name"; then die "Dieser Schlüssel gehört bereits zu einem anderen Gerät."; fi

    local psk addr4 addr6
    psk="$(wg genpsk)"
    addr4="$(net4).$host_id"
    addr6="$(net6)$(printf '%x' "$host_id")"

    local tmp; tmp="$(mktemp "$PEER_DIR/.peer.XXXXXX")"
    {
        echo "# Gerät: $name (angelegt $(date -u +%Y-%m-%dT%H:%M:%SZ))"
        echo "[Peer]"
        echo "PublicKey = $pub"
        echo "PresharedKey = $psk"
        echo "AllowedIPs = $addr4/32, $addr6/128"
    } > "$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$f"

    write_wg_conf
    apply_wg
    log "Gerät '$name' hinzugefügt: $addr4, $addr6"

    local spub; spub="$(cat "$STATE_DIR/server.pub")"
    if [[ $machine -eq 1 ]]; then
        {
            echo "PRVTVPN-BEGIN"
            echo "version=$PRVTVPN_VERSION"
            echo "server_public_key=$spub"
            echo "listen_port=${CFG[PORT]}"
            echo "preshared_key=$psk"
            echo "address4=$addr4/32"
            echo "address6=$addr6/128"
            echo "dns4=$(srv4)"
            echo "dns6=$(srv6)"
            echo "PRVTVPN-END"
        } >&3
    fi

    if [[ $gen -eq 1 ]]; then
        if [[ -z "$endpoint" ]]; then
            endpoint="$( (ip -4 route get 1.1.1.1 2>/dev/null || true) | awk '!d {for(i=1;i<NF;i++) if($i=="src"){print $(i+1); d=1; break}}')"
            [[ -n "$endpoint" ]] || die "Öffentliche Adresse unbekannt – bitte --endpoint IP angeben."
            case "$endpoint" in
                10.*|192.168.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|100.6[4-9].*|100.[7-9][0-9].*|100.1[01][0-9].*|100.12[0-7].*)
                    warn "Erkannte Adresse $endpoint ist privat – meist muss --endpoint ÖFFENTLICHE-IP angegeben werden." ;;
            esac
        fi
        local ep="$endpoint"
        [[ "$ep" == *:* ]] && ep="[$ep]"
        local conf
        conf="$(cat <<EOF
[Interface]
PrivateKey = $priv
Address = $addr4/32, $addr6/128
DNS = $(srv4), $(srv6)

[Peer]
PublicKey = $spub
PresharedKey = $psk
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = $ep:${CFG[PORT]}
PersistentKeepalive = 25
EOF
)"
        echo
        log "Konfiguration für '$name' (nur EINMAL angezeigt, der private Schlüssel wird nicht gespeichert):"
        echo "----------------------------------------------------------------"
        printf '%s\n' "$conf"
        echo "----------------------------------------------------------------"
        if have qrencode; then
            log "QR-Code für die WireGuard-App (Handy):"
            qrencode -t ansiutf8 <<<"$conf"
        fi
    fi
}

cmd_provision() {
    local name="" pub="" inst=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --pubkey) pub="${2:-}"; shift 2 ;;
            --port|--dns|--subnet4) inst+=("$1" "${2:-}"); shift 2 ;;
            --no-input-firewall|--input-firewall) inst+=("$1"); shift ;;
            -*) die "Unbekannte Option für provision: $1" ;;
            *) name="$1"; shift ;;
        esac
    done
    [[ -n "$name" && -n "$pub" ]] || die "provision NAME --pubkey KEY"
    valid_name "$name" || die "Ungültiger Gerätename."
    valid_key "$pub" || die "Ungültiger öffentlicher Schlüssel."
    ( cmd_install "${inst[@]}" )
    cmd_add_peer "$name" --pubkey "$pub" --replace --machine
}

cmd_remove_peer() {
    local name="${1:-}"
    need_root
    valid_name "$name" || die "Gerätename fehlt oder ist ungültig."
    lock; require_installed
    local f; f="$(peer_file "$name")"
    [[ -f "$f" ]] || die "Gerät '$name' gibt es nicht."
    rm -f "$f"
    write_wg_conf
    apply_wg
    log "Gerät '$name' entfernt – es kann sich nicht mehr verbinden."
}

cmd_list() {
    need_root; require_installed
    declare -A hs=()
    if iface_up; then
        while read -r k t; do hs[$k]="$t"; done < <(wg show "$WG_IF" latest-handshakes)
    fi
    printf '%-20s %-16s %s\n' "GERÄT" "ADRESSE" "LETZTE VERBINDUNG"
    local f n a k t when
    shopt -s nullglob
    for f in "$PEER_DIR"/*.peer; do
        n="$(basename "$f" .peer)"
        a="$(peer_field "$f" AllowedIPs)"; a="${a%%/*}"
        k="$(peer_field "$f" PublicKey)"
        t="${hs[$k]:-0}"
        if [[ "$t" == "0" ]]; then when="nie / nicht seit Neustart"; else when="$(date -d "@$t" '+%Y-%m-%d %H:%M:%S')"; fi
        printf '%-20s %-16s %s\n' "$n" "$a" "$when"
    done
    shopt -u nullglob
}

cmd_status() {
    need_root; require_installed
    echo "Prvt-VPN $PRVTVPN_VERSION  –  Port ${CFG[PORT]}/udp  –  DNS ${CFG[DNS]}"
    if iface_up; then echo "Tunnel:    aktiv"; else echo "Tunnel:    INAKTIV"; fi
    if nft list table inet prvtvpn >/dev/null 2>&1; then echo "Firewall:  aktiv"; else echo "Firewall:  INAKTIV"; fi
    echo "Forward:   ipv4=$(sysctl -n net.ipv4.ip_forward 2>/dev/null || echo ?) ipv6=$(sysctl -n net.ipv6.conf.all.forwarding 2>/dev/null || echo ?)"
    if use_systemd; then echo "DNS:       $(systemctl is-active unbound 2>/dev/null || true)"; fi
    echo
    cmd_list
}

cmd_uninstall() {
    [[ "${1:-}" == "--yes" ]] || die "Entfernt Prvt-VPN inkl. aller Schlüssel. Zur Bestätigung: uninstall --yes"
    need_root; lock
    load_settings || true
    if use_systemd; then
        systemctl disable --now "wg-quick@$WG_IF" >/dev/null 2>&1 || true
    fi
    if iface_up; then wg-quick down "$WG_IF" || true; fi
    nft delete table inet prvtvpn 2>/dev/null || true
    if ufw_active; then
        ufw delete allow "${CFG[PORT]:-51820}/udp" >/dev/null 2>&1 || true
        ufw delete allow in on "$WG_IF" to any port 53 >/dev/null 2>&1 || true
        ufw route delete allow in on "$WG_IF" >/dev/null 2>&1 || true
    fi
    rm -f "$UNBOUND_CONF" "$SYSCTL_FILE" "$AUTOUPD_FILE" "$WG_CONF"
    if use_systemd; then systemctl restart unbound >/dev/null 2>&1 || true; fi
    rm -rf "$STATE_DIR"
    log "Prvt-VPN wurde entfernt. (Installierte Pakete bleiben erhalten.)"
}

usage() {
    sed -n '2,25p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//' || true
    echo "Version $PRVTVPN_VERSION"
}

main() {
    local cmd="${1:-}"; shift || true
    # Reine Anzeige-Befehle schreiben auf das normale stdout.
    case "$cmd" in
        list|status|version|--version|""|help|-h|--help) exec 1>&3 ;;
    esac
    case "$cmd" in
        install)      cmd_install "$@" ;;
        add-peer)     cmd_add_peer "$@" ;;
        provision)    cmd_provision "$@" ;;
        remove-peer)  cmd_remove_peer "$@" ;;
        list)         cmd_list ;;
        status)       cmd_status ;;
        uninstall)    cmd_uninstall "$@" ;;
        version|--version) echo "$PRVTVPN_VERSION" ;;
        ""|help|-h|--help) usage ;;
        *) die "Unbekannter Befehl: $cmd (siehe 'help')" ;;
    esac
}

main "$@"

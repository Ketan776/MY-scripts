#!/usr/bin/env bash
# SuperNmap.Sh - live host discovery with Nmap
# Usage: sudo ./SuperNmap.Sh
# Run only on networks you own or are authorised to test.

BASE_DIR="/tmp/SuperNmap"    # each target gets its own folder inside

DJOBS=8        # discovery scans run at the same time
PJOBS=8        # port scans run at the same time
UDP_TOP=100    # number of UDP ports for the -sU scan (Nmap default is 1000)
FAST=(-T4 --min-rate 1000 --max-retries 2)    # speed settings for port scans

die() { echo "[!] $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run as root: sudo $0"
command -v nmap >/dev/null || die "nmap is not installed"
command -v ip >/dev/null || die "'ip' command not found (install iproute2)"

# Create a directory if missing; refuse symlinks
make_dir() {
    [[ -L $1 ]] && die "$1 is a symlink, refusing to use it"
    mkdir -p "$1" || die "Cannot create $1"
}

# Step 0: main directory
make_dir "$BASE_DIR"

# Step 1: target and interface
read -rp "Enter target IP, IP range or network (e.g. 192.168.1.10 | 192.168.1.1-50 | 192.168.1.0/24): " TARGET
[[ $TARGET =~ ^[0-9]{1,3}(\.[0-9]{1,3}(-[0-9]{1,3})?){3}(/(1[6-9]|2[0-9]|3[0-2]))?$ ]] \
    || die "Invalid target (IPv4 only, prefix /16 to /32)"

echo
echo "Scan scope:"
echo "  1) This IP only"
echo "  2) Full Network"
read -rp "Choose [1]: " SCOPE_CHOICE
SCOPE_CHOICE=${SCOPE_CHOICE:-1}
if [[ $SCOPE_CHOICE == 2 && $TARGET != */* && $TARGET != *-* ]]; then
    TARGET="${TARGET%.*}.0/24"
    echo "[*] Expanded to full network: $TARGET"
fi

# Folder for this target ("/" is not allowed in names, so it becomes "_")
SCAN_DIR="$BASE_DIR/scann-${TARGET//\//_}"
make_dir "$SCAN_DIR"
WORK_DIR=$SCAN_DIR
RESULT="$WORK_DIR/Live-host.Text"
OTHER="$WORK_DIR/Other-host.Text"    # found, but outside the target
PORTS="$WORK_DIR/Open-Port.Text"
SERVICES="$WORK_DIR/Service-Version.Text"
OS_FILE="$WORK_DIR/OS-Fingerprint.Text"
IDS_FILE="$WORK_DIR/IDS-Bypass.Text"
RUN_DIR=$(mktemp -d "$WORK_DIR/run_XXXXXX") || die "Cannot create run directory"
SCOPE="$RUN_DIR/scope.txt"

# Every address that belongs to the target
nmap -sL -n "$TARGET" -oG - 2>/dev/null | awk '/^Host:/{print $2}' > "$SCOPE"
[[ -s $SCOPE ]] || die "Nmap could not read target $TARGET"

DEF_IF=$(ip route get "$(head -n1 "$SCOPE")" 2>/dev/null | grep -oP 'dev \K\S+' | head -n1)
[[ -z $DEF_IF || $DEF_IF == lo ]] && DEF_IF=$(ip route show default | grep -oP 'dev \K\S+' | head -n1)
read -rp "Network interface [${DEF_IF:-eth0}]: " IFACE
IFACE=${IFACE:-${DEF_IF:-eth0}}
ip link show "$IFACE" >/dev/null 2>&1 || die "Interface $IFACE not found"

echo
echo "Which scan do you want to perform?"
echo "  1) Network Scan (Live Host detection)"
echo "  2) Port scan"
echo "  3) Service & version detection"
echo "  4) OS Fingerprinting"
echo "  5) Bypass IDS & Firewall"
echo "  6) Full Scan"
read -rp "Choose (comma-separate for more than one) [6]: " STAGE_CHOICE
STAGE_CHOICE=${STAGE_CHOICE:-6}

RUN_DISCOVERY=0 RUN_PORTS=0 RUN_SERVICE=0 RUN_OS=0 RUN_IDS=0
IFS=',' read -ra STAGE_LIST <<< "$STAGE_CHOICE"
for c in "${STAGE_LIST[@]}"; do
    c=$(tr -dc '0-9' <<< "$c")
    case $c in
        ""|1) RUN_DISCOVERY=1 ;;
        2) RUN_PORTS=1 ;;
        3) RUN_SERVICE=1 ;;
        4) RUN_OS=1 ;;
        5) RUN_IDS=1 ;;
        6) RUN_DISCOVERY=1; RUN_PORTS=1; RUN_SERVICE=1; RUN_OS=1; RUN_IDS=1 ;;
        *) die "Invalid scan choice: $c" ;;
    esac
done
# Each stage below only runs if you picked it directly, or picked Full Scan (6).
# Stages 2-5 skip host discovery entirely when chosen on their own: they scan the
# target address(es) you entered, the same way "nmap <options> <target>" would.

SLAAC=""
if (( RUN_DISCOVERY )); then
    read -rp "Run the SLAAC script? It sends router advertisements (test lab only) [y/N]: " SLAAC
fi

ZOMBIE="" FTP="" VULN=""
if (( RUN_PORTS )); then
    read -rp "Zombie IP for idle scan -sI (Enter to skip): " ZOMBIE
    read -rsp "FTP bounce server for -b, as user:pass@server (hidden, Enter to skip): " FTP
    echo
fi
if (( RUN_SERVICE )); then
    read -rp "Run intrusive checks (vuln scripts, port 9100 probe)? Needs permission [y/N]: " VULN
    echo
fi
if (( RUN_IDS )); then
    echo "[!] Stage 5 sends fragmented, spoofed and evasive packets to test IDS/firewall detection."
    echo "    Only run this against systems you are authorised to test."
    echo
fi

(( RUN_DISCOVERY )) && { touch "$RESULT" "$OTHER" || die "Cannot write in $WORK_DIR"; }

# Pull addresses from scan report lines, script output and traceroute hops
extract_ips() {
    local lines
    lines=$(awk '
        /^Nmap scan report for/ && !/host down/ {print; next}
        /^TRACEROUTE/ {tr=1; next}
        tr && /^$/ {tr=0}
        tr {print; next}
        /^\|/ {
            # DHCP replies also list masks, routers and DNS: keep only the server
            if ($0 ~ /broadcast-dhcp-discover/) dhcp=1
            if (!dhcp || $0 ~ /Server Identifier/) print
            if ($0 ~ /^\|_/) dhcp=0
        }' "$1")
    # IPv4
    grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' <<< "$lines" | grep -vxE '0\.0\.0\.0|255\.255\.255\.255'
    # IPv6 (skips MAC addresses, multicast and loopback)
    grep -oiE '[0-9a-f]*(:[0-9a-f]*){2,7}' <<< "$lines" |
        awk -F: '(/::/ || NF==8) && !/^[Ff][Ff]/ && $0!="::" && $0!="::1"'
}

# Append an address only if the file does not already have it
add_host() {
    local file=$1 ip=$2 method=$3
    awk -F'\t' -v ip="$ip" '$1==ip {f=1} END {exit !f}' "$file" && return 1
    printf '%s\t%s\n' "$ip" "$method" >> "$file"
}

LOG="$RUN_DIR/errors.log"
: > "$LOG"
trap 'echo; echo "Stopped."; trap - INT TERM; kill 0' INT TERM

# ---------- progress and parallel jobs ----------
progress() {    # progress "<title>" <done> <total>
    printf '\r%-15s %3d%%' "$1" $(( $3 ? $2 * 100 / $3 : 100 ))
}

start_stage() {    # start_stage "<title>" <total> <max jobs>
    TITLE=$1 TOTAL=$2 MAX=$3 DONE=0 RUNNING=0
    progress "$TITLE" 0 "$TOTAL"
}

reap() {    # wait for one job to finish
    wait -n
    RUNNING=$((RUNNING-1)) DONE=$((DONE+1))
    progress "$TITLE" "$DONE" "$TOTAL"
}

submit() {    # run a command in the background, limited to MAX jobs
    while (( RUNNING >= MAX )); do reap; done
    "$@" &
    RUNNING=$((RUNNING+1))
}

finish_stage() {
    while (( RUNNING > 0 )); do reap; done
    progress "$TITLE" 1 1
    echo
}

# ---------- Stage 1: live host discovery ----------
if (( RUN_DISCOVERY )); then
LABELS=() MODES=() CMDS=()
declare -A SEEN
# run "<label>" <live|info> <nmap args...>   (adds the scan to the queue)
run() {
    local label=$1 mode=$2; shift 2
    [[ -n ${SEEN["$*"]} ]] && return    # skip an identical command
    SEEN["$*"]=1
    LABELS+=("$label") MODES+=("$mode") CMDS+=("$(printf '%q ' "$@")")
}

discover() {    # discover <number>
    local -a args
    eval "args=(${CMDS[$1]})"
    nmap -T4 "${args[@]}" > "$RUN_DIR/$1.txt" 2>&1 \
        || echo "${LABELS[$1]}: $(tail -n1 "$RUN_DIR/$1.txt")" >> "$LOG"
}

# 1. Basic scans
run "ping-sweep"   live -sn "$TARGET"
run "no-dns"       live -sn -n "$TARGET"
run "reverse-dns"  live -sn -R "$TARGET"
run "list-scan"    info -sL "$TARGET"

# 2. Probe methods (--disable-arp-ping makes them really run on a local subnet)
run "ARP"            live -sn -PR "$TARGET"
NOARP=(-sn --disable-arp-ping)
run "ICMP-echo"      live "${NOARP[@]}" -PE "$TARGET"
run "ICMP-timestamp" live "${NOARP[@]}" -PP "$TARGET"
run "ICMP-netmask"   live "${NOARP[@]}" -PM "$TARGET"
run "TCP-SYN"        live "${NOARP[@]}" -PS22,80,443 "$TARGET"
run "TCP-ACK"        live "${NOARP[@]}" -PA80,443 "$TARGET"
run "UDP"            live "${NOARP[@]}" -PU53,161 "$TARGET"
run "SCTP"           live "${NOARP[@]}" -PY80 "$TARGET"
run "IP-protocol"    live "${NOARP[@]}" -PO1,2,4 "$TARGET"

# 3. IPv6 and broadcast discovery
run "v6-echo-newtargets" live -6 -sn --script targets-ipv6-multicast-echo --script-args newtargets -e "$IFACE"
run "broadcast-ping"     live --script broadcast-ping -e "$IFACE"

# 4. IPv4 broadcast discovery
for s in broadcast-ping broadcast-igmp-discovery broadcast-dns-service-discovery \
         broadcast-netbios-master-browser broadcast-upnp-info broadcast-wsdd-discover \
         broadcast-dhcp-discover broadcast-listener lltd-discovery; do
    run "$s" live --script "$s" -e "$IFACE"
done

# 5. IPv6 discovery
V6=(targets-ipv6-multicast-echo targets-ipv6-multicast-invalid-dst targets-ipv6-multicast-mld)
[[ $SLAAC =~ ^[Yy]$ ]] && V6+=(targets-ipv6-multicast-slaac)
for s in "${V6[@]}"; do
    run "$s" live -6 --script "$s" -e "$IFACE"
done

# 6. Passive and path-based discovery
run "sniffer"    live --script targets-sniffer --script-args targets-sniffer.timeout=30s -e "$IFACE"
run "traceroute" live -sn --traceroute --script targets-traceroute --script-args newtargets "$TARGET"

# 7. newtargets feed
run "feed-broadcast-ping" live -sn --script broadcast-ping --script-args newtargets -e "$IFACE"
V6_LIST=$(IFS=,; echo "${V6[*]}")
run "feed-ipv6" live -6 -sn --script "$V6_LIST" --script-args newtargets -e "$IFACE"

start_stage "Live host scan" ${#CMDS[@]} "$DJOBS"
for i in "${!CMDS[@]}"; do submit discover "$i"; done
finish_stage

# Collect the results in the original order
for i in "${!CMDS[@]}"; do
    [[ ${MODES[$i]} == info ]] && continue
    while read -r ip; do
        [[ -z $ip ]] && continue
        if [[ $ip == *:* ]] || grep -qxF "$ip" "$SCOPE"; then
            add_host "$RESULT" "$ip" "${LABELS[$i]}"
        else
            add_host "$OTHER" "$ip" "${LABELS[$i]}"
        fi
    done < <(extract_ips "$RUN_DIR/$i.txt" | sort -u)
done

mapfile -t HOSTS < <(cut -f1 "$RESULT")
else
    # No discovery: scan every address named by the target directly, as a plain
    # "nmap <target>" would, instead of only hosts a ping sweep found.
    mapfile -t HOSTS < "$SCOPE"
fi

# port_task <ip> <file id> <title> <nmap args...>   (used by stages 2, 4 and 5)
port_task() {
    local ip=$1 out="$PDIR/$2" title=$3; shift 3
    local -a opts=() speed=("${FAST[@]}")
    local a
    [[ $ip == *:* ]] && opts=(-6)
    [[ $ip == [Ff][Ee]80:* ]] && opts+=(-e "$IFACE")    # link-local needs an interface
    [[ $1 == -sI ]] && speed=()                         # idle scan must keep its own timing
    [[ $1 == -sU ]] && speed=(-T4 --min-rate 1000)
    for a in "$@"; do
        case $a in
            -T[0-5]|--scan-delay*|--max-rate*) speed=() ;;    # don't clash with a chosen timing template
            --spoof-mac*) opts+=(-e "$IFACE") ;;
        esac
    done
    local shown="nmap $* $ip"
    [[ -n $FTP ]] && shown=${shown//"$FTP"/<ftp-login>}    # keep the password out of the report
    printf '\n--- %s ---\n$ %s\n' "$title" "$shown" > "$out.txt"
    nmap "${opts[@]}" -Pn -n "${speed[@]}" "$@" -oG "$out.gnmap" "$ip" >> "$out.txt" 2>&1 \
        || echo "$ip $title: $(tail -n1 "$out.txt")" >> "$LOG"
}

open_ports() {    # open_ports <host number>: ports reported as exactly "open"
    local f
    for f in "$PDIR/$1"-*.gnmap; do
        [[ -f $f ]] && grep '^Host:' "$f" | grep -v 'Protocols:' | grep -oE '[0-9]+/open/(tcp|udp|sctp)'
    done | awk -F/ '{print $1 "/" $3}' | sort -t/ -k2,2 -k1,1n -u
}

TCP=() UDP=()    # filled in by Stage 2, read by Stage 3

# ---------- Stage 2: port scanning ----------
if (( RUN_PORTS )); then
# Format of each entry: "<title>|<nmap arguments>"
SCANS=(
    # 1. TCP scan types
    "SYN|-sS"
    "Connect|-sT"
    "ACK|-sA"
    "Window|-sW"
    "Maimon|-sM"
    "Null|-sN"
    "FIN|-sF"
    "Xmas|-sX"
    "Custom flags|--scanflags SYNFIN"
    # 2. Other protocols
    "UDP|-sU --top-ports $UDP_TOP --max-retries 1"
    "SCTP INIT|-sY"
    "SCTP COOKIE-ECHO|-sZ"
    "IP protocols|-sO -p 0-254"
    # 3. Port selection
    "One port|-p 22"
    "Port list|-p 22,80,443"
    "Range 1-1000|-p 1-1000"
    "All ports|-p-"
    "By service name|-p http,https"
    "TCP and UDP|-sS -sU -p T:22,80,U:53,161"
    "Top 100|-F"
    "Top 500|--top-ports 500"
    "All except 25|-p- --exclude-ports 25"
    "In order 1-100|-r -p 1-100"
)
[[ -n $FTP ]] && SCANS+=("FTP bounce|-b")

PDIR="$RUN_DIR/ports"
mkdir -p "$PDIR"

IDLE=0
if [[ -n $ZOMBIE ]]; then
    for ip in "${HOSTS[@]}"; do [[ $ip != *:* ]] && IDLE=$((IDLE+1)); done
fi

start_stage "Port scan" $(( ${#HOSTS[@]} * ${#SCANS[@]} + IDLE )) "$PJOBS"

for h in "${!HOSTS[@]}"; do
    ip=${HOSTS[$h]}
    for n in "${!SCANS[@]}"; do
        IFS='|' read -r title argline <<< "${SCANS[$n]}"
        read -ra args <<< "$argline"
        if [[ $argline == -b ]]; then
            [[ $ip == *:* ]] && { DONE=$((DONE+1)); continue; }    # IPv4 only
            args+=("$FTP")
        fi
        submit port_task "$ip" "$h-$(printf '%02d' "$n")" "$title" "${args[@]}"
    done
done
while (( RUNNING > 0 )); do reap; done

# Idle scans run one at a time, because they share the zombie
if [[ -n $ZOMBIE ]]; then
    MAX=1
    for h in "${!HOSTS[@]}"; do
        [[ ${HOSTS[$h]} == *:* ]] && continue
        submit port_task "${HOSTS[$h]}" "$h-90" "Idle" -sI "$ZOMBIE"
    done
    while (( RUNNING > 0 )); do reap; done
    MAX=$PJOBS
fi

finish_stage

# Build Open-Port.Text: summary first, then full output for each host
{
    echo "Port scan of $TARGET - $(date)"
    echo; echo "===== SUMMARY (open ports) ====="
    (( ${#HOSTS[@]} )) || echo "No live hosts found"
    for h in "${!HOSTS[@]}"; do
        all=$(open_ports "$h" | paste -sd' ' -)
        echo "${HOSTS[$h]}: ${all:-none found}"
    done
    for h in "${!HOSTS[@]}"; do
        printf '\n==================== %s ====================\n' "${HOSTS[$h]}"
        cat "$PDIR/$h"-*.txt
    done
} > "$PORTS"
SUMMARY=$(sed -n '/^===== SUMMARY/,/^$/p' "$PORTS")

# Extract open TCP/UDP ports per host for Stage 3, while the raw files still exist
if (( RUN_SERVICE )); then
    for h in "${!HOSTS[@]}"; do
        TCP[h]=$(open_ports "$h" | grep '/tcp$' | cut -d/ -f1 | paste -sd, -)
        UDP[h]=$(open_ports "$h" | grep '/udp$' | cut -d/ -f1 | paste -sd, -)
    done
fi
rm -rf "$PDIR"    # these files can contain the FTP login
FTP=""
else
    SUMMARY="(Port scan not selected)"
fi

# ---------- Stage 3: service and version detection ----------
if (( RUN_SERVICE )); then
PDIR="$RUN_DIR/service"
mkdir -p "$PDIR"

# pick <open list> <wanted ports...>: the wanted ports that are open
pick() {
    local list=",$1," p out=""; shift
    for p in "$@"; do [[ $list == *",$p,"* ]] && out+="${out:+,}$p"; done
    echo "$out"
}

SVC=()    # entries: "<host number>|<title>|<nmap arguments>"
add() { SVC+=("$h|$1|$2"); }
# add_port "<title>" "<nmap arguments>" <ports...>
#   - after a port scan (Stage 2 ran too): only added if one of the ports was found open
#   - standalone (Stage 3 picked on its own): always added, against the listed ports directly
add_port() {
    local title=$1 args=$2 ports; shift 2
    if (( RUN_PORTS )); then
        ports=$(pick "${TCP[h]}" "$@")
        [[ -z $ports ]] && return
    else
        ports=$(IFS=,; echo "$*")
    fi
    add "$title" "$args -p $ports"
}

for h in "${!HOSTS[@]}"; do
    # With a port scan to draw on, restrict to the ports it found open.
    # Standalone, there is no such list yet, so run plain "nmap -sV <target>"
    # style commands and let each command find its own open ports.
    if (( RUN_PORTS )); then
        t=${TCP[h]}
        add "UDP top 20 versions" "-sU -sV --top-ports 20"
        [[ -n ${UDP[h]} ]] && add "Open UDP port versions" "-sU -sV -p ${UDP[h]}"
        [[ -n $(pick "${UDP[h]}" 161) ]] && add "SNMP info" "-sU -p 161 --script snmp-info,snmp-sysdescr"
        [[ -n $(pick "${UDP[h]}" 123) ]] && add "NTP info" "-sU -p 123 --script ntp-info"
        if [[ -z $t ]]; then
            continue    # the port scan found no open TCP ports here; nothing more to check
        fi
        PORTOPT="-p $t"
    else
        add "UDP top 20 versions" "-sU -sV --top-ports 20"
        add "SNMP info" "-sU -p 161 --script snmp-info,snmp-sysdescr"
        add "NTP info"  "-sU -p 123 --script ntp-info"
        PORTOPT=""
    fi
    add "OS detection" "-sS -O --osscan-guess $PORTOPT"

    # Basic version detection
    add "Version detection" "-sS -sV --reason $PORTOPT"
    # Detection intensity
    add "Version light"       "-sV --version-light $PORTOPT"
    add "Version intensity 5" "-sV --version-intensity 5 $PORTOPT"
    add "Version all"         "-sV --version-all $PORTOPT"
    add "Version trace"       "-sV --version-trace $PORTOPT"
    # Scripts and OS detection
    add "Default scripts" "-sV -sC $PORTOPT"
    add "Banner grab"     "-sV --script banner $PORTOPT"
    add "Versions and OS" "-sS -sV -O $PORTOPT"
    add "Aggressive"      "-A $PORTOPT"

    # Service-specific scripts
    add_port "SSH"        "-sV --script ssh2-enum-algos,ssh-hostkey,ssh-auth-methods" 22
    add_port "HTTP"       "-sV --script http-title,http-server-header,http-methods,http-headers,http-robots.txt,http-security-headers" 80 443 8000 8080 8443
    add_port "HTTP paths" "--script http-enum" 80 443 8000 8080 8443
    add_port "SSL/TLS"    "-sV --script ssl-cert,ssl-enum-ciphers" 443 465 993 995 8443
    add_port "SMB"        "--script smb-os-discovery,smb-protocols,smb2-security-mode,smb2-time" 139 445
    add_port "FTP"        "-sV --script ftp-anon,ftp-syst" 21
    add_port "SMTP"       "-sV --script smtp-commands,smtp-open-relay" 25 587
    add_port "DNS"        "-sV --script dns-nsid,dns-recursion" 53
    add_port "RDP"        "-sV --script rdp-ntlm-info,rdp-enum-encryption" 3389
    add_port "MySQL"      "-sV --script mysql-info" 3306
    add_port "MS-SQL"     "-sV --script ms-sql-info,ms-sql-ntlm-info" 1433
    add_port "LDAP"       "-sV --script ldap-rootdse" 389
    add_port "NFS/RPC"    "-sV --script rpcinfo,nfs-showmount" 111

    if [[ $VULN =~ ^[Yy]$ ]]; then
        add "Vulnerability scripts" "-sV --script VULNSET $PORTOPT"
        add_port "Port 9100 (can make printers print)" "-sV --allports" 9100
    fi
done

# One extra run that reads all IPv4 hosts from a file (-iL)
IPLIST="$RUN_DIR/live_ips.txt"
printf '%s\n' "${HOSTS[@]}" | grep -v : > "$IPLIST"
all_hosts() {
    nmap "${FAST[@]}" -Pn -n -sS -sV -iL "$IPLIST" > "$PDIR/all.txt" 2>&1 \
        || echo "All hosts: $(tail -n1 "$PDIR/all.txt")" >> "$LOG"
}
EXTRA=0
[[ -s $IPLIST ]] && EXTRA=1

start_stage "Service scan" $(( ${#SVC[@]} + EXTRA )) "$PJOBS"
(( EXTRA )) && submit all_hosts
for n in "${!SVC[@]}"; do
    IFS='|' read -r h title argline <<< "${SVC[$n]}"
    read -ra args <<< "$argline"
    for j in "${!args[@]}"; do
        [[ ${args[j]} == VULNSET ]] && args[j]="vuln and not dos and not http-slowloris-check"
    done
    args+=(--script-timeout 3m)
    submit port_task "${HOSTS[$h]}" "$h-$(printf '%04d' "$n")" "$title" "${args[@]}"
done
finish_stage

{
    echo "Service and version detection of $TARGET - $(date)"
    for h in "${!HOSTS[@]}"; do
        printf '\n==================== %s ====================\n' "${HOSTS[$h]}"
        cat "$PDIR/$h"-*.txt
    done
    if (( EXTRA )); then
        printf '\n==================== All hosts (-sS -sV -iL) ====================\n'
        cat "$PDIR/all.txt"
    fi
} > "$SERVICES"
rm -rf "$PDIR"
fi

# ---------- Stage 4: OS fingerprinting ----------
if (( RUN_OS )); then
PDIR="$RUN_DIR/os"
mkdir -p "$PDIR"

OSARR=()    # entries: "<host number>|<title>|<nmap arguments>"
addos() { OSARR+=("$h|$1|$2"); }
for h in "${!HOSTS[@]}"; do
    [[ ${HOSTS[$h]} == *:* ]] && continue    # -O is IPv4 only in classic Nmap
    addos "OS detection"                "-O"
    addos "OS detection (osscan-guess)" "-O --osscan-guess"
    addos "OS detection (limited)"      "-O --osscan-limit"
    addos "OS detection (fast)"         "-O --max-os-tries 1"
    addos "OS detection (verbose)"      "-O -v"
    addos "Aggressive (-A)"             "-A"
    addos "IP ID sequence"              "-O --script ipidseq"
    addos "SMB OS discovery"            "--script smb-os-discovery -p445"
    addos "HTTP server header"          "--script http-server-header -p80,443"
done

start_stage "OS scan" ${#OSARR[@]} "$PJOBS"
for n in "${!OSARR[@]}"; do
    IFS='|' read -r h title argline <<< "${OSARR[$n]}"
    read -ra args <<< "$argline"
    submit port_task "${HOSTS[$h]}" "$h-$(printf '%04d' "$n")" "$title" "${args[@]}"
done
finish_stage

{
    echo "OS fingerprinting of $TARGET - $(date)"
    for h in "${!HOSTS[@]}"; do
        printf '\n==================== %s ====================\n' "${HOSTS[$h]}"
        if [[ ${HOSTS[$h]} == *:* ]]; then
            echo "Skipped: -O (OS detection) only supports IPv4"
        else
            cat "$PDIR/$h"-*.txt 2>/dev/null
        fi
    done
} > "$OS_FILE"
rm -rf "$PDIR"
fi

# ---------- Stage 5: bypass IDS and firewall ----------
if (( RUN_IDS )); then
PDIR="$RUN_DIR/ids"
mkdir -p "$PDIR"

IDSARR=()    # entries: "<host number>|<title>|<nmap arguments>"
addids() { IDSARR+=("$h|$1|$2"); }
for h in "${!HOSTS[@]}"; do
    addids "Fragmented packets"     "-f -p 1-100"
    addids "Tiny fragments"         "-ff -p 1-100"
    addids "Custom MTU"             "--mtu 24 -p 1-100"
    addids "Decoys (random)"        "-D RND:5 -p 1-100"
    addids "Spoofed source port 53" "-g 53 -p 1-100"
    addids "Spoofed source port 80" "--source-port 80 -p 1-100"
    addids "Extra data length"      "--data-length 25 -p 1-100"
    # T0/T1 also set a multi-minute scan-delay; a later --scan-delay overrides just that part
    addids "Paranoid timing (T0)"   "-T0 --scan-delay 10ms --max-retries 1 -p 1-100"
    addids "Sneaky timing (T1)"     "-T1 --scan-delay 10ms --max-retries 1 -p 1-100"
    addids "Scan delay"             "--scan-delay 200ms --max-retries 1 -p 1-100"
    addids "Rate limited"           "--max-rate 5 -p 1-100"
    addids "Bad checksum"           "--badsum -p 1-100"
    addids "Spoofed MAC"            "--spoof-mac 0 -p 1-100"
    addids "ACK firewall map"       "-sA -p 1-100"
    addids "Firewalk"               "--traceroute --script firewalk --host-timeout 1m -p 1-100"
    addids "Firewall bypass script" "--script firewall-bypass --host-timeout 1m"
    [[ ${HOSTS[$h]} != *:* ]] && addids "Decoys with own IP" "-D 203.0.113.5,203.0.113.6,ME,203.0.113.7"
done

start_stage "IDS scan" ${#IDSARR[@]} "$PJOBS"
for n in "${!IDSARR[@]}"; do
    IFS='|' read -r h title argline <<< "${IDSARR[$n]}"
    read -ra args <<< "$argline"
    submit port_task "${HOSTS[$h]}" "$h-$(printf '%04d' "$n")" "$title" "${args[@]}"
done
finish_stage

{
    echo "IDS/firewall evasion test of $TARGET - $(date)"
    for h in "${!HOSTS[@]}"; do
        printf '\n==================== %s ====================\n' "${HOSTS[$h]}"
        cat "$PDIR/$h"-*.txt 2>/dev/null
    done
} > "$IDS_FILE"
rm -rf "$PDIR"
fi

echo
if (( RUN_PORTS )); then
    echo "$SUMMARY"
    echo
fi
if (( RUN_DISCOVERY )); then
    echo "Live hosts   : $(wc -l < "$RESULT")  ->  $RESULT"
    echo "Other hosts  : $(wc -l < "$OTHER")  ->  $OTHER"
fi
(( RUN_PORTS ))   && echo "Open ports   : $PORTS"
(( RUN_SERVICE )) && echo "Services     : $SERVICES"
(( RUN_OS ))      && echo "OS fingerprint: $OS_FILE"
(( RUN_IDS ))     && echo "IDS/Firewall  : $IDS_FILE"
[[ -s $LOG ]] && echo "Failed scans : $(wc -l < "$LOG")  ->  $LOG"

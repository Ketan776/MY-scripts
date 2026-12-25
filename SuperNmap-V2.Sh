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

# Folder for this target ("/" is not allowed in names, so it becomes "_")
SCAN_DIR="$BASE_DIR/scann-${TARGET//\//_}"
make_dir "$SCAN_DIR"
WORK_DIR=$SCAN_DIR
RESULT="$WORK_DIR/Live-host.Text"
OTHER="$WORK_DIR/Other-host.Text"    # found, but outside the target
PORTS="$WORK_DIR/Open-Port.Text"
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

read -rp "Run the SLAAC script? It sends router advertisements (test lab only) [y/N]: " SLAAC
read -rp "Zombie IP for idle scan -sI (Enter to skip): " ZOMBIE
read -rsp "FTP bounce server for -b, as user:pass@server (hidden, Enter to skip): " FTP
echo; echo

touch "$RESULT" "$OTHER" || die "Cannot write in $WORK_DIR"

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

# ---------- live host discovery ----------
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

# ---------- port scanning ----------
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

# port_task <ip> <file id> <title> <nmap args...>
port_task() {
    local ip=$1 out="$PDIR/$2" title=$3; shift 3
    local -a opts=() speed=("${FAST[@]}")
    [[ $ip == *:* ]] && opts=(-6)
    [[ $ip == [Ff][Ee]80:* ]] && opts+=(-e "$IFACE")    # link-local needs an interface
    [[ $1 == -sI ]] && speed=()                         # idle scan must keep its own timing
    [[ $1 == -sU ]] && speed=(-T4 --min-rate 1000)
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

mapfile -t HOSTS < <(cut -f1 "$RESULT")
IDLE=0
if [[ -n $ZOMBIE ]]; then
    for ip in "${HOSTS[@]}"; do [[ $ip != *:* ]] && IDLE=$((IDLE+1)); done
fi

start_stage "Port scan" $(( ${#HOSTS[@]} * (${#SCANS[@]} + 1) + IDLE )) "$PJOBS"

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

# Service versions and default scripts on the open TCP ports
for h in "${!HOSTS[@]}"; do
    tcp=$(open_ports "$h" | grep '/tcp$' | cut -d/ -f1 | paste -sd, -)
    if [[ -n $tcp ]]; then
        submit port_task "${HOSTS[$h]}" "$h-99" "Service versions" -sS -sV -sC -p "$tcp"
    else
        DONE=$((DONE+1))
    fi
done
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
rm -rf "$PDIR"    # these files can contain the FTP login

echo
echo "$SUMMARY"
echo
echo "Live hosts  : $(wc -l < "$RESULT")  ->  $RESULT"
echo "Other hosts : $(wc -l < "$OTHER")  ->  $OTHER"
echo "Open ports  : $PORTS"
[[ -s $LOG ]] && echo "Failed scans: $(wc -l < "$LOG")  ->  $LOG"

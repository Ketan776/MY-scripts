#!/usr/bin/env bash
# SuperNmap.Sh - live host discovery with Nmap
# Usage: sudo ./SuperNmap.Sh
# Run only on networks you own or are authorised to test.

WORK_DIR="/tmp/SuperNmap"    # everything is stored here

die() { echo "[!] $*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Run as root: sudo $0"
command -v nmap >/dev/null || die "nmap is not installed"
command -v ip >/dev/null || die "'ip' command not found (install iproute2)"

# Step 0: directories
for d in "$WORK_DIR"; do
    [[ -L $d ]] && die "$d is a symlink, refusing to use it"
    if [[ -d $d ]]; then
        echo "[*] $d already exists"
    else
        mkdir -p "$d" || die "Cannot create $d"
        echo "[+] Created $d"
    fi
done

# Step 1: target and interface
read -rp "Enter target IP, IP range or network (e.g. 192.168.1.10 | 192.168.1.1-50 | 192.168.1.0/24): " TARGET
[[ $TARGET =~ ^[0-9]{1,3}(\.[0-9]{1,3}(-[0-9]{1,3})?){3}(/(1[6-9]|2[0-9]|3[0-2]))?$ ]] \
    || die "Invalid target (IPv4 only, prefix /16 to /32)"

SAFE=${TARGET//\//_}
RESULT="$WORK_DIR/live_host_${SAFE}.Text"
OTHER="$WORK_DIR/other_hosts_${SAFE}.Text"    # found, but outside the target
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
    grep -oE '\b([0-9]{1,3}\.){3}[0-9]{1,3}\b' <<< "$lines"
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

N=0
# run "<label>" <live|info> <nmap args...>
run() {
    local label=$1 mode=$2; shift 2
    N=$((N+1))
    local raw="$RUN_DIR/$N.txt" new=0 ip
    echo "[*] $label: nmap $*"
    if ! nmap "$@" > "$raw" 2>&1; then
        echo "    [!] failed: $(tail -n1 "$raw")"
        return
    fi
    if [[ $mode == info ]]; then
        echo "    saved to $raw (does not prove a host is live)"
        return
    fi
    while read -r ip; do
        [[ -z $ip ]] && continue
        if [[ $ip == *:* ]] || grep -qxF "$ip" "$SCOPE"; then
            add_host "$RESULT" "$ip" "$label" && { echo "    [+] new host: $ip"; new=$((new+1)); }
        else
            add_host "$OTHER" "$ip" "$label"
        fi
    done < <(extract_ips "$raw" | sort -u)
    echo "    new hosts: $new"
}

echo; echo "=== 1. Basic scans ==="
run "ping-sweep"   live -sn "$TARGET"
run "no-dns"       live -sn -n "$TARGET"
run "reverse-dns"  live -sn -R "$TARGET"
run "list-scan"    info -sL "$TARGET"
run "skip-ping-Pn" info -Pn "$TARGET"

echo; echo "=== 2. Probe methods ==="
run "ARP"            live -sn -PR "$TARGET"
# --disable-arp-ping makes these probes really run on a local subnet
NOARP=(-sn --disable-arp-ping)
run "ICMP-echo"      live "${NOARP[@]}" -PE "$TARGET"
run "ICMP-timestamp" live "${NOARP[@]}" -PP "$TARGET"
run "ICMP-netmask"   live "${NOARP[@]}" -PM "$TARGET"
run "TCP-SYN"        live "${NOARP[@]}" -PS22,80,443 "$TARGET"
run "TCP-ACK"        live "${NOARP[@]}" -PA80,443 "$TARGET"
run "UDP"            live "${NOARP[@]}" -PU53,161 "$TARGET"
run "SCTP"           live "${NOARP[@]}" -PY80 "$TARGET"
run "IP-protocol"    live "${NOARP[@]}" -PO1,2,4 "$TARGET"

echo; echo "=== 3. IPv6 and broadcast discovery ==="
run "v6-echo-newtargets" live -6 -sn --script targets-ipv6-multicast-echo --script-args newtargets -e "$IFACE"
run "broadcast-ping"     live --script broadcast-ping -e "$IFACE"

echo; echo "=== 4. IPv4 broadcast discovery ==="
for s in broadcast-ping broadcast-igmp-discovery broadcast-dns-service-discovery \
         broadcast-netbios-master-browser broadcast-upnp-info broadcast-wsdd-discover \
         broadcast-dhcp-discover broadcast-listener lltd-discovery; do
    run "$s" live --script "$s" -e "$IFACE"
done

echo; echo "=== 5. IPv6 discovery ==="
V6=(targets-ipv6-multicast-echo targets-ipv6-multicast-invalid-dst targets-ipv6-multicast-mld)
[[ $SLAAC =~ ^[Yy]$ ]] && V6+=(targets-ipv6-multicast-slaac)
for s in "${V6[@]}"; do
    run "$s" live -6 --script "$s" -e "$IFACE"
done

echo; echo "=== 6. Passive and path-based discovery ==="
run "sniffer"    live --script targets-sniffer --script-args targets-sniffer.timeout=30s -e "$IFACE"
run "traceroute" live --traceroute --script targets-traceroute --script-args newtargets "$TARGET"

echo; echo "=== 7. newtargets feed ==="
run "feed-broadcast-ping" live -sn --script broadcast-ping --script-args newtargets -e "$IFACE"
V6_LIST=$(IFS=,; echo "${V6[*]}")
run "feed-ipv6" live -6 -sn --script "$V6_LIST" --script-args newtargets -e "$IFACE"

echo
echo "=== Done ==="
echo "Live hosts  : $(wc -l < "$RESULT")  ->  $RESULT"
echo "Other hosts : $(wc -l < "$OTHER")  ->  $OTHER"
echo "Raw output  : $RUN_DIR"
echo
cat "$RESULT"

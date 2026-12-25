# MY-scripts

A collection of my security and networking scripts, written for learning and authorised testing.

> **Warning:** Use these scripts only on networks you own or have written permission to test. Unauthorised scanning may be illegal.

## Scripts

| Script | Description |
|---|---|
| [`SuperNmap.Sh`](SuperNmap.Sh) | Finds live hosts on a network using several Nmap discovery methods |

## SuperNmap.Sh

Runs Nmap discovery methods one by one and lists each live host once, with the method that first found it.

### Features

- Accepts a single IPv4 address, a range or a network (`/16` to `/32`)
- Suggests the network interface
- Basic scans, ARP, ICMP, TCP, UDP, SCTP and IP protocol probes
- IPv4 broadcast, IPv6 multicast, passive and traceroute-based discovery using NSE scripts
- Keeps addresses outside the target in a separate file
- Saves the raw output of each command that it runs

### Requirements

- Linux with Bash
- `nmap`
- `iproute2` (the `ip` command)
- GNU `grep`
- Root access

Install on Debian, Ubuntu or Kali:

```bash
sudo apt install nmap iproute2
```

Install on RHEL, Rocky or Fedora:

```bash
sudo dnf install nmap iproute
```

### Usage

```bash
git clone https://github.com/Ketan776/MY-scripts.git
cd MY-scripts
chmod +x SuperNmap.Sh
sudo ./SuperNmap.Sh
```

The script asks for:

1. **Target:** for example `192.168.1.10`, `192.168.1.1-50` or `192.168.1.0/24`
2. **Network interface:** press Enter to accept the suggestion
3. **SLAAC script:** default is **No**. It sends IPv6 router advertisements, so enable it only in a test lab.

### Output

Everything is saved in `/tmp/SuperNmap/`. For the target `192.168.1.0/24`:

| Path | Contents |
|---|---|
| `live_host_192.168.1.0_24.Text` | Live hosts and discovery method |
| `other_hosts_192.168.1.0_24.Text` | Addresses found outside the target |
| `run_XXXXXX/` | Raw output of each command |

Results from earlier runs on the same target are kept, and only new addresses are added. Many systems clear `/tmp` on reboot, so copy anything you want to keep.

### Notes

- The `-sL` and `-Pn` results are saved but not counted as live hosts, because they don't prove a host is up.
- The `-Pn` step port-scans every address and can be slow on large networks.
- IPv6 addresses found on the local link are added to the live hosts file.
- Broadcast and multicast methods only reach your local network segment.

## Author

**Ketan Dange** ([@Ketan776](https://github.com/Ketan776))

| `-i, --iface` | Interface to sniff on (e.g. `wlo1`) |
| `-f, --filter` | BPF filter (e.g. `icmp`, `tcp port 80`) |
| `-c, --count` | Number of packets to capture (0 = until Ctrl+C) |
| `-w, --write` | Save captured packets to a pcap file |

### Examples
```bash
sudo .venv/bin/python sniffer.py -i wlo1 -c 50              # 50 packets on Wi-Fi
sudo .venv/bin/python sniffer.py -i wlo1 -f icmp            # ICMP only
sudo .venv/bin/python sniffer.py -i wlo1 -f "port 53"       # DNS traffic only
sudo .venv/bin/python sniffer.py -i wlo1 -w capture.pcap    # save to pcap
```

## Screenshots
| First capture | Decoding TCP / UDP |
|---|---|
| ![first run](screenshots/02-first-run.png) | ![decode](screenshots/03-decode.png) |

| HTTP in clear text (curl + sniffer) | BPF filter (`-f icmp`) |
|---|---|
| ![http](screenshots/04-http-cleartext.png) | ![filter](screenshots/06-bpf-filter.png) |

| pcap read by tcpdump | IPv6 / ICMPv6 |
|---|---|
| ![pcap](screenshots/07-pcap.png) | ![ipv6](screenshots/08-ipv6.png) |

| Capture summary |
|---|
| ![summary](screenshots/09-summary.png) |

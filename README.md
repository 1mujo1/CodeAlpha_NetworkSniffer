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
| ![first run](screenshots/first-run.png) | ![decode](screenshots/decode.png) |

| HTTP in clear text (curl + sniffer) | BPF filter (`-f icmp`) |
|---|---|
| ![http](screenshots/http-cleartext.png) | ![filter](screenshots/bpf-filter.png) |

| pcap read by tcpdump | IPv6 / ICMPv6 |
|---|---|
| ![pcap](screenshots/pcap.png) | ![ipv6](screenshots/ipv6.png) |

| Capture summary |
|---|
| ![summary](screenshots/summary.png) |

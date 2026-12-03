import argparse
from scapy.all import sniff, IP, IPv6 , TCP, UDP, ICMP , Raw , PcapWriter , ICMPv6EchoRequest, ICMPv6EchoReply
from collections import Counter

proto_counts = Counter()
talkers = Counter()

writer = None
 
def handle(pkt):
    if writer:
        writer.write(pkt)

    if pkt.haslayer(IP):
        src, dst, ver = pkt[IP].src, pkt[IP].dst, "IPv4"
        talkers[src] +=1
    elif pkt.haslayer(IPv6):
        src, dst, ver = pkt[IPv6].src, pkt[IPv6].dst, "IPv6"
        talkers[src] +=1
    else:
        return                      

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        print(f"[TCP]  {src}:{tcp.sport} -> {dst}:{tcp.dport}  flags={tcp.flags} {ver}")
        proto_counts["TCP"] +=1 
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        print(f"[UDP] {src}:{udp.sport} -> {dst}:{udp.dport} {ver}")
        proto_counts["UDP"] += 1
 
    elif pkt.haslayer(ICMP):
        icmp = pkt[ICMP]
        print(f"[ICMP] {src} -> {dst} type={icmp.type} code={icmp.code}")
        proto_counts["ICMP"] += 1

    elif pkt.haslayer(ICMPv6EchoReply):
        icmp6 = pkt[ICMPv6EchoReply]
        print(f"[ICMPv6] {src} -> {dst} echo-reply  type={icmp6.type} code={icmp6.code}")
        proto_counts["ICMPv6EchoReply"] += 1
 
    elif pkt.haslayer(ICMPv6EchoRequest):
        icmp6 = pkt[ICMPv6EchoRequest]
        print(f"[ICMPv6] {src} -> {dst} echo-request  type={icmp6.type} code={icmp6.code}")
        proto_counts["ICMPv6EchoRequest"] += 1

    else:
        print(f"{src} -> {dst}  {ver}")
        proto_counts["Other"] += 1
    
    if pkt.haslayer(Raw):
        data = bytes(pkt[Raw].load)[:32]
        print(f"payload ({len(pkt[Raw].load)} bytes): {data}")


def print_summary():
    total = sum(proto_counts.values())
    print("\n===== Capture summary =====")
    print(f"Total packets: {total}")

    print("Protocols:")
    for proto, count in proto_counts.most_common():
        print(f"  {proto:<8} {count}")

    print("Top talkers:")
    for ip, count in talkers.most_common(5):
        print(f"  {ip:<40} {count}")


def main():
    global writer
    parser = argparse.ArgumentParser(description="CodeAlpha network sniffer (Scapy)")
    parser.add_argument("-i", "--iface", help="interface to sniff on (default: scapy's choice)")
    parser.add_argument("-f", "--filter", help='BPF filter, e.g. "icmp" or "tcp port 80"')
    parser.add_argument("-c", "--count", type=int, default=0, help="packets to capture (0 = unlimited)")
    parser.add_argument("-w" , "--write",  metavar="FILE", help="save captured packets to a pcap file")

    args = parser.parse_args()

    if args.write:
        writer = PcapWriter(args.write, append=False, sync=True)

    print(f"[*] Sniffing on {args.iface or 'default'} | filter={args.filter} | count={args.count or '∞'}  (Ctrl+C to stop)")
    try:
        sniff(iface=args.iface, filter=args.filter, count=args.count, prn=handle, store=False)
    finally:
        if writer:
            writer.close()
        print_summary()

if __name__ == "__main__":
    main()

from scapy.all import sniff, IP, TCP, UDP, ICMP , Raw 

def handle(pkt):
    if not pkt.haslayer(IP):
        return                      # skip non-IP frames (STP, ARP...)

    ip = pkt[IP]
    src, dst = ip.src, ip.dst

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        print(f"[TCP]  {src}:{tcp.sport} -> {dst}:{tcp.dport}  flags={tcp.flags}")
    elif pkt.haslayer(UDP):
        # TODO: same idea as TCP — use pkt[UDP].sport / .dport
        udp = pkt[UDP]
        print(f"[UDP] {src}:{udp.sport} -> {dst}:{udp.dport}") 
    elif pkt.haslayer(ICMP):
        # TODO: print src -> dst plus pkt[ICMP].type and pkt[ICMP].code
        icmp = pkt[ICMP]
        print(f"[ICMP] {src} -> {dst} type={icmp.type} code={icmp.code}")
    else:
        print(f"[IP proto={ip.proto}] {src} -> {dst}")
    
    if pkt.haslayer(Raw):
        data = bytes(pkt[Raw].load)[:32]
        print(f"       payload ({len(pkt[Raw].load)} bytes): {data}")

sniff(prn=handle, store=False, count=20)

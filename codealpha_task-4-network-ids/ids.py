from scapy.all import sniff, IP, TCP

def detect_intrusion(packet):
    if packet.haslayer(IP):
        ip_layer = packet[IP]
        print(f"IP Packet: {ip_layer.src} -> {ip_layer.dst}")

    if packet.haslayer(TCP):
        tcp_layer = packet[TCP]
        if tcp_layer.dport == 80:
            print("⚠ Possible HTTP traffic detected")

sniff(prn=detect_intrusion, count=10)

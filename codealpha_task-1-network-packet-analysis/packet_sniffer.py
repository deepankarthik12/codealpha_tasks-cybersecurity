from scapy.all import sniff, IP, TCP, UDP, Raw

def analyze_packet(packet):
    if packet.haslayer(IP):
        print("Source IP      :", packet[IP].src)
        print("Destination IP :", packet[IP].dst)

        if packet.haslayer(TCP):
            print("Protocol       : TCP")
        elif packet.haslayer(UDP):
            print("Protocol       : UDP")
        else:
            print("Protocol       : Other")

        if packet.haslayer(Raw):
            print("Payload        :", packet[Raw].load)

        print("-" * 40)

sniff(count=5, prn=analyze_packet)

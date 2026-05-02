from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
from datetime import datetime

def analyze_packet(packet):
    timestamp = datetime.now().strftime("%H:%M:%S")

    if IP in packet:
        src_ip   = packet[IP].src
        dst_ip   = packet[IP].dst
        protocol = packet[IP].proto

        print(f"\n{'='*55}")
        print(f"  Time     : {timestamp}")
        print(f"  Source IP : {src_ip}")
        print(f"  Dest IP   : {dst_ip}")

        if TCP in packet:
            src_port = packet[TCP].sport
            dst_port = packet[TCP].dport
            flags    = packet[TCP].flags
            print(f"  Protocol  : TCP")
            print(f"  Src Port  : {src_port}  -->  Dst Port: {dst_port}")
            print(f"  TCP Flags : {flags}")

        elif UDP in packet:
            src_port = packet[UDP].sport
            dst_port = packet[UDP].dport
            print(f"  Protocol  : UDP")
            print(f"  Src Port  : {src_port}  -->  Dst Port: {dst_port}")

        elif ICMP in packet:
            print(f"  Protocol  : ICMP (Ping)")

        else:
            print(f"  Protocol  : Other (Proto No: {protocol})")

        if Raw in packet:
            raw_data = packet[Raw].load
            try:
                decoded = raw_data.decode('utf-8', errors='replace')
                preview = decoded[:80] + "..." if len(decoded) > 80 else decoded
                print(f"  Payload   : {preview}")
            except:
                print(f"  Payload   : [Binary Data]")

def start_sniffer():
    print("=" * 55)
    print("       CodeAlpha - Basic Network Sniffer")
    print("=" * 55)
    print("  Capturing live packets... Press Ctrl+C to stop.\n")
    sniff(filter="ip", prn=analyze_packet, count=0, store=False)

if __name__ == "__main__":
    start_sniffer()
# CodeAlpha - Basic Network Sniffer

## Cybersecurity Internship — Task 1

### Description
A Python-based network packet sniffer that captures and analyzes 
live network traffic in real time using Scapy.

### Features
- Captures live IP packets in real time
- Analyzes TCP, UDP and ICMP protocols
- Displays Source & Destination IP addresses
- Shows port numbers for each connection
- Identifies common services (HTTP, HTTPS, DNS, SSH)
- Displays payload preview

### Tools & Libraries
- Python 3.11
- Scapy 2.7

### How to Run
1. Install dependency:
   pip install scapy
2. Open CMD as Administrator
3. Run:
   python network_sniffer.py

### Sample Output
- Source IP : 192.168.1.43
- Dest IP   : 142.250.82.212
- Protocol  : UDP
- Src Port  : 62956 --> Dst Port: 19305

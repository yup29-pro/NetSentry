import os
from datetime import datetime
from scapy.all import Ether, IP, TCP, UDP, ICMP, DNS, DNSQR, wrpcap

def generate_test_pcaps(output_dir: str):
    os.makedirs(output_dir, exist_ok=True)

    # 1. Normal traffic PCAP
    normal_pkts = []
    base_time = datetime(2026, 11, 28, 10, 0, 0).timestamp()
    for i in range(25):
        pkt = Ether()/IP(src="192.168.1.50", dst="93.184.216.34")/TCP(sport=50000+i, dport=443, flags="A")
        pkt.time = base_time + (i * 0.5)
        normal_pkts.append(pkt)
    wrpcap(os.path.join(output_dir, "normal_traffic.pcap"), normal_pkts)

    # 2. Port scan PCAP (Simulates rapid scan across 25 ports within 5s from 10.0.0.99)
    scan_pkts = []
    scan_time = datetime(2026, 11, 28, 10, 5, 0).timestamp()
    for port in range(20, 45):
        pkt = Ether()/IP(src="10.0.0.99", dst="192.168.1.10")/TCP(sport=43210, dport=port, flags="S")
        pkt.time = scan_time + ((port - 20) * 0.1)
        scan_pkts.append(pkt)
    wrpcap(os.path.join(output_dir, "port_scan.pcap"), scan_pkts)

    # 3. SYN Flood PCAP (Simulates 60 SYN packets within 2s)
    syn_pkts = []
    syn_time = datetime(2026, 11, 28, 10, 10, 0).timestamp()
    for i in range(60):
        pkt = Ether()/IP(src="198.51.100.77", dst="192.168.1.200")/TCP(sport=30000+i, dport=80, flags="S")
        pkt.time = syn_time + (i * 0.02)
        syn_pkts.append(pkt)
    wrpcap(os.path.join(output_dir, "syn_flood.pcap"), syn_pkts)

    # 4. DNS Anomaly PCAP (Excessively long domain simulating DNS tunneling)
    dns_pkts = []
    dns_time = datetime(2026, 11, 28, 10, 15, 0).timestamp()
    long_domain = "exfiltration-stage-1-chunk-49f8a8473c91a030b42f.tunnel.malicious-c2.net"
    pkt = Ether()/IP(src="192.168.1.155", dst="8.8.8.8")/UDP(sport=53535, dport=53)/DNS(rd=1, qd=DNSQR(qname=long_domain))
    pkt.time = dns_time
    dns_pkts.append(pkt)
    wrpcap(os.path.join(output_dir, "dns_tunnel.pcap"), dns_pkts)

    print("Test PCAPs generated successfully in:", output_dir)

if __name__ == "__main__":
    generate_test_pcaps("test_data")

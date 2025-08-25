#!/usr/bin/env python3
"""
Demo script showing the Network Security Toolkit features
"""

import time
import json
from datetime import datetime

# Import our modules  
from scanner import LANScanner
from arp_detector import ARPSpoofDetector
from traffic_logger import TrafficLogger
from utils import print_banner, get_local_network, format_bytes

def demo_scanner():
    """Demo the LAN scanner functionality."""
    print("\n" + "="*60)
    print("1. LAN DEVICE SCANNER DEMO")
    print("="*60)
    
    print("[*] Creating LAN Scanner...")
    scanner = LANScanner(network="127.0.0.1/32", timeout=1, verbose=True)
    
    print("[*] Scanner configuration:")
    print(f"    Network: {scanner.network}")
    print(f"    Timeout: {scanner.timeout}s")
    
    # Create some sample results to show functionality
    sample_hosts = [
        {
            'ip': '192.168.1.1',
            'hostname': 'router.local',
            'mac': '00:1e:68:d4:23:a1',
            'method': 'arp',
            'timestamp': datetime.now().isoformat()
        },
        {
            'ip': '192.168.1.10',
            'hostname': 'desktop-pc',
            'mac': 'b8:27:eb:a1:c4:56',
            'method': 'ping',
            'timestamp': datetime.now().isoformat()
        },
        {
            'ip': '192.168.1.25',
            'hostname': 'Unknown',
            'mac': '52:54:00:12:34:56',
            'method': 'arp',
            'timestamp': datetime.now().isoformat()
        }
    ]
    
    print("\n[*] Example scan results:")
    scanner.print_results(sample_hosts)
    
    # Show save functionality
    scanner.save_results(sample_hosts, "demo_scan_results.json")
    scanner.save_results(sample_hosts, "demo_scan_results.csv")
    
    return sample_hosts

def demo_arp_detector():
    """Demo the ARP spoof detector functionality."""
    print("\n" + "="*60)
    print("2. ARP SPOOF DETECTOR DEMO")
    print("="*60)
    
    print("[*] Creating ARP Spoof Detector...")
    detector = ARPSpoofDetector(interface="eth0", verbose=True, output_file="demo_arp_alerts.log")
    
    print("[*] ARP Detector configuration:")
    print(f"    Interface: {detector.interface}")
    print(f"    Alert file: {detector.output_file}")
    print(f"    Lock mechanism: Active")
    
    # Simulate some ARP cache entries and alerts
    print("\n[*] Simulating ARP cache entries...")
    detector.arp_cache = {
        '192.168.1.1': {
            'mac': '00:1e:68:d4:23:a1',
            'first_seen': datetime.now(),
            'last_seen': datetime.now()
        },
        '192.168.1.10': {
            'mac': 'b8:27:eb:a1:c4:56',
            'first_seen': datetime.now(),
            'last_seen': datetime.now(),
            'mac_changes': 1
        }
    }
    
    # Simulate a security alert
    sample_alert = {
        'type': 'ARP_SPOOFING',
        'severity': 'HIGH',
        'timestamp': datetime.now().isoformat(),
        'description': 'ARP spoofing detected for IP 192.168.1.1',
        'details': {
            'target_ip': '192.168.1.1',
            'original_mac': '00:1e:68:d4:23:a1',
            'spoofed_mac': '52:54:00:ab:cd:ef',
            'interface': 'eth0'
        }
    }
    
    print("\n[*] Example security alert:")
    detector.handle_alert(sample_alert)
    
    detector.print_statistics()

def demo_traffic_logger():
    """Demo the traffic logger functionality."""
    print("\n" + "="*60)
    print("3. TRAFFIC LOGGER/SNIFFER DEMO")
    print("="*60)
    
    print("[*] Creating Traffic Logger...")
    logger = TrafficLogger(interface="eth0", bpf_filter="tcp port 80", verbose=True)
    
    print("[*] Traffic Logger configuration:")
    print(f"    Interface: {logger.interface}")
    print(f"    BPF Filter: {logger.bpf_filter}")
    print(f"    Payload capture: Disabled (for privacy)")
    
    # Simulate some captured packets
    print("\n[*] Simulating captured packet data...")
    
    sample_packets = [
        {
            'timestamp': datetime.now().isoformat(),
            'packet_id': 1,
            'length': 74,
            'protocols': ['Ethernet', 'IP', 'TCP'],
            'ip_src': '192.168.1.10',
            'ip_dst': '93.184.216.34',
            'tcp_sport': 54321,
            'tcp_dport': 80,
            'tcp_flags': 24,
            'service': 'HTTP'
        },
        {
            'timestamp': datetime.now().isoformat(),
            'packet_id': 2,
            'length': 1514,
            'protocols': ['Ethernet', 'IP', 'TCP'],
            'ip_src': '93.184.216.34',
            'ip_dst': '192.168.1.10',
            'tcp_sport': 80,
            'tcp_dport': 54321,
            'tcp_flags': 24,
            'service': 'HTTP'
        },
        {
            'timestamp': datetime.now().isoformat(),
            'packet_id': 3,
            'length': 342,
            'protocols': ['Ethernet', 'IP', 'UDP'],
            'ip_src': '192.168.1.10',
            'ip_dst': '8.8.8.8',
            'udp_sport': 12345,
            'udp_dport': 53,
            'service': 'DNS'
        }
    ]
    
    # Simulate statistics
    logger.packet_count = len(sample_packets)
    logger.start_time = datetime.now()
    logger.captured_packets = sample_packets
    logger.protocol_stats.update({'Ethernet': 3, 'IP': 3, 'TCP': 2, 'UDP': 1})
    logger.size_stats = {'total_bytes': 1930, 'avg_packet_size': 643}
    
    print("\n[*] Example captured packets:")
    for packet in sample_packets:
        logger.print_packet_info(packet)
    
    logger.print_final_statistics()
    
    # Save to different formats
    logger.save_packets("demo_traffic.json", "json")
    logger.save_packets("demo_traffic.csv", "csv")

def show_features():
    """Show the main features of the toolkit."""
    print("\n" + "="*60)
    print("NETWORK SECURITY TOOLKIT FEATURES")
    print("="*60)
    
    features = [
        "✓ LAN Device Discovery",
        "  • ARP scanning for fast host discovery",
        "  • Ping sweep for additional detection",
        "  • MAC address and hostname resolution",
        "  • Multi-threaded scanning for performance",
        "  • Export results in JSON, CSV, or text",
        "",
        "✓ ARP Spoof Detection", 
        "  • Real-time ARP packet monitoring",
        "  • MAC address change detection",
        "  • Gateway spoofing alerts",
        "  • ARP storm detection",
        "  • Automatic alert logging",
        "",
        "✓ Traffic Analysis",
        "  • Packet capture and logging",
        "  • Protocol identification",
        "  • Service detection (HTTP, DNS, SSH, etc.)",
        "  • Network statistics and reporting",
        "  • Multiple export formats",
        "",
        "✓ Security Features",
        "  • Man-in-the-middle attack detection",
        "  • Network anomaly identification",
        "  • Real-time security alerts",
        "  • Comprehensive logging",
        "  • Thread-safe operations"
    ]
    
    for feature in features:
        print(feature)

def main():
    """Run the complete demo."""
    print_banner()
    
    print("Welcome to the Network Security Toolkit Demo!")
    print("This demo shows the three main tools and their capabilities.")
    
    show_features()
    
    # Demo each tool
    demo_scanner()
    demo_arp_detector()  
    demo_traffic_logger()
    
    print("\n" + "="*60)
    print("DEMO COMPLETE")
    print("="*60)
    print("Files created:")
    print("• demo_scan_results.json - LAN scan results")
    print("• demo_scan_results.csv - LAN scan results")
    print("• demo_arp_alerts.log - ARP spoof alerts")
    print("• demo_traffic.json - Traffic capture data")
    print("• demo_traffic.csv - Traffic capture data")
    print("• security_alerts.log - Security alerts log")
    
    print("\nTo use the actual tools:")
    print("• python main.py scan --network 192.168.1.0/24 --verbose")
    print("• python main.py arp --interface eth0 --duration 60")
    print("• python main.py traffic --interface eth0 --count 100")
    
    print("\nNote: Some features require root privileges for network access.")

if __name__ == "__main__":
    main()

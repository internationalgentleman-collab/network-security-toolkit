"""
Traffic Logger/Sniffer Module
Captures and logs network packets for analysis.
"""

import json
import csv
import time
from datetime import datetime
from collections import defaultdict

try:
    from scapy.all import sniff, wrpcap, get_if_list, Ether, IP, TCP, UDP, ICMP, ARP
except ImportError:
    print("[!] Error: scapy library not found. Please install it: pip install scapy")
    exit(1)

from utils import get_default_interface, format_bytes
from config import TRAFFIC_LOGGER_CONFIG

class TrafficLogger:
    """Traffic Logger for capturing and analyzing network packets."""
    
    def __init__(self, interface=None, bpf_filter=None, verbose=False):
        """
        Initialize the Traffic Logger.
        
        Args:
            interface (str): Network interface to monitor
            bpf_filter (str): BPF filter string
            verbose (bool): Enable verbose output
        """
        self.interface = interface or get_default_interface()
        self.bpf_filter = bpf_filter
        self.verbose = verbose
        
        # Statistics
        self.packet_count = 0
        self.start_time = None
        self.protocol_stats = defaultdict(int)
        self.size_stats = {'total_bytes': 0, 'avg_packet_size': 0}
        self.captured_packets = []
        
        if self.verbose:
            print(f"[*] Traffic Logger initialized on interface: {self.interface}")
            if self.bpf_filter:
                print(f"[*] Using filter: {self.bpf_filter}")
    
    def packet_callback(self, packet):
        """
        Process captured packets.
        
        Args:
            packet: Scapy packet object
        """
        if self.start_time is None:
            self.start_time = datetime.now()
        
        self.packet_count += 1
        
        # Extract packet information
        packet_info = self.extract_packet_info(packet)
        
        # Update statistics
        self.update_statistics(packet, packet_info)
        
        # Store packet for later analysis
        self.captured_packets.append(packet_info)
        
        # Print packet info if verbose
        if self.verbose:
            self.print_packet_info(packet_info)
        
        # Periodic statistics update
        if self.packet_count % 100 == 0:
            self.print_brief_stats()
    
    def extract_packet_info(self, packet):
        """
        Extract relevant information from a packet.
        
        Args:
            packet: Scapy packet object
            
        Returns:
            dict: Packet information
        """
        info = {
            'timestamp': datetime.now().isoformat(),
            'packet_id': self.packet_count,
            'length': len(packet),
            'protocols': []
        }
        
        # Ethernet layer
        if packet.haslayer(Ether):
            eth = packet[Ether]
            info['eth_src'] = eth.src
            info['eth_dst'] = eth.dst
            info['eth_type'] = hex(eth.type)
            info['protocols'].append('Ethernet')
        
        # IP layer
        if packet.haslayer(IP):
            ip = packet[IP]
            info.update({
                'ip_src': ip.src,
                'ip_dst': ip.dst,
                'ip_proto': ip.proto,
                'ip_len': ip.len,
                'ip_ttl': ip.ttl,
                'ip_flags': ip.flags
            })
            info['protocols'].append('IP')
            
            # TCP layer
            if packet.haslayer(TCP):
                tcp = packet[TCP]
                info.update({
                    'tcp_sport': tcp.sport,
                    'tcp_dport': tcp.dport,
                    'tcp_flags': tcp.flags,
                    'tcp_seq': tcp.seq,
                    'tcp_ack': tcp.ack,
                    'tcp_window': tcp.window
                })
                info['protocols'].append('TCP')
                
                # Identify common services
                service = self.identify_service(tcp.sport, tcp.dport)
                if service:
                    info['service'] = service
            
            # UDP layer
            elif packet.haslayer(UDP):
                udp = packet[UDP]
                info.update({
                    'udp_sport': udp.sport,
                    'udp_dport': udp.dport,
                    'udp_len': udp.len
                })
                info['protocols'].append('UDP')
                
                # Identify common services
                service = self.identify_service(udp.sport, udp.dport)
                if service:
                    info['service'] = service
            
            # ICMP layer
            elif packet.haslayer(ICMP):
                icmp = packet[ICMP]
                info.update({
                    'icmp_type': icmp.type,
                    'icmp_code': icmp.code
                })
                info['protocols'].append('ICMP')
        
        # ARP layer
        elif packet.haslayer(ARP):
            arp = packet[ARP]
            info.update({
                'arp_op': arp.op,
                'arp_psrc': arp.psrc,
                'arp_pdst': arp.pdst,
                'arp_hwsrc': arp.hwsrc,
                'arp_hwdst': arp.hwdst
            })
            info['protocols'].append('ARP')
        
        # Extract payload if present and requested
        if TRAFFIC_LOGGER_CONFIG['capture_payload']:
            payload = self.extract_payload(packet)
            if payload:
                info['payload'] = payload
        
        return info
    
    def identify_service(self, sport, dport):
        """
        Identify common network services based on port numbers.
        
        Args:
            sport (int): Source port
            dport (int): Destination port
            
        Returns:
            str: Service name or None
        """
        common_ports = {
            20: 'FTP-Data', 21: 'FTP', 22: 'SSH', 23: 'Telnet',
            25: 'SMTP', 53: 'DNS', 67: 'DHCP-Server', 68: 'DHCP-Client',
            80: 'HTTP', 110: 'POP3', 119: 'NNTP', 123: 'NTP',
            143: 'IMAP', 161: 'SNMP', 194: 'IRC', 443: 'HTTPS',
            465: 'SMTPS', 563: 'NNTPS', 587: 'SMTP', 993: 'IMAPS',
            995: 'POP3S', 1080: 'SOCKS', 3389: 'RDP', 5432: 'PostgreSQL',
            3306: 'MySQL', 1521: 'Oracle', 1433: 'MSSQL'
        }
        
        # Check both source and destination ports
        for port in [sport, dport]:
            if port in common_ports:
                return common_ports[port]
        
        return None
    
    def extract_payload(self, packet):
        """
        Extract and format packet payload.
        
        Args:
            packet: Scapy packet object
            
        Returns:
            str: Formatted payload or None
        """
        try:
            if packet.haslayer('Raw'):
                payload = packet['Raw'].load
                
                # Try to decode as text
                try:
                    return payload.decode('utf-8', errors='replace')[:200]  # Limit length
                except:
                    # Return hex representation for binary data
                    return payload.hex()[:200]
        except:
            pass
        
        return None
    
    def update_statistics(self, packet, packet_info):
        """
        Update traffic statistics.
        
        Args:
            packet: Scapy packet object
            packet_info (dict): Extracted packet information
        """
        # Protocol statistics
        for protocol in packet_info['protocols']:
            self.protocol_stats[protocol] += 1
        
        # Size statistics
        packet_size = len(packet)
        self.size_stats['total_bytes'] += packet_size
        self.size_stats['avg_packet_size'] = int(self.size_stats['total_bytes'] / self.packet_count)
    
    def print_packet_info(self, packet_info):
        """
        Print detailed packet information.
        
        Args:
            packet_info (dict): Packet information dictionary
        """
        protocols = " -> ".join(packet_info['protocols'])
        
        print(f"[{packet_info['packet_id']}] {packet_info['timestamp']}")
        print(f"    Protocols: {protocols}")
        print(f"    Length: {packet_info['length']} bytes")
        
        if 'ip_src' in packet_info:
            print(f"    IP: {packet_info['ip_src']} -> {packet_info['ip_dst']}")
        
        if 'tcp_sport' in packet_info:
            flags = packet_info['tcp_flags']
            print(f"    TCP: {packet_info['tcp_sport']} -> {packet_info['tcp_dport']} [Flags: {flags}]")
        
        if 'udp_sport' in packet_info:
            print(f"    UDP: {packet_info['udp_sport']} -> {packet_info['udp_dport']}")
        
        if 'service' in packet_info:
            print(f"    Service: {packet_info['service']}")
        
        if 'payload' in packet_info and packet_info['payload']:
            print(f"    Payload: {packet_info['payload'][:50]}...")
        
        print()
    
    def print_brief_stats(self):
        """Print brief statistics update."""
        if self.start_time:
            duration = (datetime.now() - self.start_time).total_seconds()
            pps = self.packet_count / duration if duration > 0 else 0
            
            print(f"[*] Stats: {self.packet_count} packets, "
                  f"{format_bytes(self.size_stats['total_bytes'])}, "
                  f"{pps:.1f} pps")
    
    def print_final_statistics(self):
        """Print comprehensive final statistics."""
        if not self.start_time:
            print("[!] No packets captured.")
            return
        
        duration = (datetime.now() - self.start_time).total_seconds()
        
        print("\n" + "="*60)
        print("TRAFFIC CAPTURE SUMMARY")
        print("="*60)
        
        print(f"Capture Duration: {duration:.1f} seconds")
        print(f"Total Packets: {self.packet_count}")
        print(f"Total Bytes: {format_bytes(self.size_stats['total_bytes'])}")
        print(f"Average Packet Size: {self.size_stats['avg_packet_size']:.1f} bytes")
        print(f"Packets per Second: {self.packet_count / duration:.1f}" if duration > 0 else "N/A")
        print(f"Bytes per Second: {format_bytes(self.size_stats['total_bytes'] / duration)}" if duration > 0 else "N/A")
        
        print("\nProtocol Distribution:")
        total_protocols = sum(self.protocol_stats.values())
        for protocol, count in sorted(self.protocol_stats.items(), key=lambda x: x[1], reverse=True):
            percentage = (count / total_protocols) * 100 if total_protocols > 0 else 0
            print(f"  {protocol}: {count} ({percentage:.1f}%)")
        
        print("="*60)
    
    def save_packets(self, filename, output_format):
        """
        Save captured packets to file.
        
        Args:
            filename (str): Output filename
            output_format (str): Output format (json, csv, pcap)
        """
        if not self.captured_packets and output_format != 'pcap':
            print("[!] No packets to save.")
            return
        
        try:
            if output_format == 'json':
                self._save_json(filename)
            elif output_format == 'csv':
                self._save_csv(filename)
            elif output_format == 'pcap':
                self._save_pcap(filename)
            
            print(f"[+] Packets saved to: {filename}")
            
        except Exception as e:
            print(f"[!] Error saving packets: {str(e)}")
    
    def _save_json(self, filename):
        """Save packets in JSON format."""
        capture_data = {
            'capture_info': {
                'interface': self.interface,
                'filter': self.bpf_filter,
                'start_time': self.start_time.isoformat() if self.start_time else None,
                'duration': (datetime.now() - self.start_time).total_seconds() if self.start_time else 0,
                'total_packets': self.packet_count,
                'total_bytes': self.size_stats['total_bytes']
            },
            'statistics': {
                'protocols': dict(self.protocol_stats),
                'size_stats': self.size_stats
            },
            'packets': self.captured_packets
        }
        
        with open(filename, 'w') as f:
            json.dump(capture_data, f, indent=2)
    
    def _save_csv(self, filename):
        """Save packets in CSV format."""
        if not self.captured_packets:
            return
        
        # Get all unique fields from all packets
        all_fields = set()
        for packet in self.captured_packets:
            all_fields.update(packet.keys())
        
        # Sort fields for consistent output
        fieldnames = sorted(all_fields)
        
        with open(filename, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            
            for packet in self.captured_packets:
                # Handle list fields (convert to string)
                row = {}
                for field in fieldnames:
                    value = packet.get(field, '')
                    if isinstance(value, list):
                        row[field] = ', '.join(map(str, value))
                    else:
                        row[field] = value
                writer.writerow(row)
    
    def _save_pcap(self, filename):
        """Save raw packets in PCAP format."""
        # We need to save the raw scapy packets, not the processed info
        # This requires capturing the original packets during sniffing
        print("[!] PCAP format requires raw packet capture during sniffing.")
        print("    Use 'tcpdump' or modify the sniffer to store raw packets.")
    
    def start_capture(self, count=0, output_file=None, output_format='json'):
        """
        Start packet capture.
        
        Args:
            count (int): Number of packets to capture (0 for infinite)
            output_file (str): Output filename
            output_format (str): Output format
        """
        print(f"[*] Starting traffic capture on interface: {self.interface}")
        if self.bpf_filter:
            print(f"[*] Using filter: {self.bpf_filter}")
        print(f"[*] Packet count: {'Unlimited' if count == 0 else count}")
        print("[*] Press Ctrl+C to stop\n")
        
        try:
            # Start packet capture
            sniff(
                iface=self.interface,
                prn=self.packet_callback,
                filter=self.bpf_filter,
                count=count if count > 0 else 0,
                timeout=1
            )
            
        except KeyboardInterrupt:
            print("\n[*] Capture stopped by user")
        except Exception as e:
            print(f"[!] Capture error: {str(e)}")
        finally:
            self.print_final_statistics()
            
            if output_file:
                self.save_packets(output_file, output_format)

"""
ARP Spoof Detection Module
Detects ARP spoofing attacks and potential man-in-the-middle attempts.
"""

import time
import json
import threading
from datetime import datetime
from collections import defaultdict

try:
    from scapy.all import ARP, sniff, get_if_hwaddr, get_if_addr
except ImportError:
    print("[!] Error: scapy library not found. Please install it: pip install scapy")
    exit(1)

from utils import get_default_interface, send_alert
from config import ARP_DETECTOR_CONFIG

class ARPSpoofDetector:
    """ARP Spoof Detector for identifying potential man-in-the-middle attacks."""
    
    def __init__(self, interface=None, verbose=False, output_file=None):
        """
        Initialize the ARP Spoof Detector.
        
        Args:
            interface (str): Network interface to monitor
            verbose (bool): Enable verbose output
            output_file (str): File to save alerts
        """
        self.interface = interface or get_default_interface()
        self.verbose = verbose
        self.output_file = output_file
        
        # ARP cache to track IP-MAC mappings
        self.arp_cache = {}
        
        # Suspicious activity tracking
        self.suspicious_activity = defaultdict(list)
        
        # Alert counters
        self.alert_count = 0
        
        # Lock for thread safety
        self.lock = threading.Lock()
        
        if self.verbose:
            print(f"[*] ARP Spoof Detector initialized on interface: {self.interface}")
            try:
                local_ip = get_if_addr(self.interface)
                local_mac = get_if_hwaddr(self.interface)
                print(f"[*] Local IP: {local_ip}, MAC: {local_mac}")
            except Exception as e:
                print(f"[!] Could not get interface info: {str(e)}")
    
    def process_arp_packet(self, packet):
        """
        Process ARP packets and detect suspicious activity.
        
        Args:
            packet: Scapy packet object
        """
        if not packet.haslayer(ARP):
            return
        
        arp_packet = packet[ARP]
        
        # Only process ARP replies (op=2)
        if arp_packet.op != 2:
            return
        
        src_ip = arp_packet.psrc
        src_mac = arp_packet.hwsrc
        timestamp = datetime.now()
        
        with self.lock:
            # Check if this IP has been seen before
            if src_ip in self.arp_cache:
                cached_mac = self.arp_cache[src_ip]['mac']
                
                # MAC address changed - potential ARP spoofing
                if cached_mac != src_mac:
                    self.detect_arp_spoofing(src_ip, cached_mac, src_mac, timestamp)
                
                # Update timestamp for existing entry
                self.arp_cache[src_ip]['last_seen'] = timestamp
                
            else:
                # New IP-MAC mapping
                self.arp_cache[src_ip] = {
                    'mac': src_mac,
                    'first_seen': timestamp,
                    'last_seen': timestamp
                }
                
                if self.verbose:
                    print(f"[+] New ARP entry: {src_ip} -> {src_mac}")
            
            # Check for duplicate IP announcements (multiple MACs claiming same IP)
            self.check_duplicate_ip(src_ip, src_mac, timestamp)
            
            # Check for rapid ARP requests (potential ARP storm)
            self.check_arp_storm(src_ip, src_mac, timestamp)
    
    def detect_arp_spoofing(self, ip, old_mac, new_mac, timestamp):
        """
        Detect and alert on ARP spoofing attempts.
        
        Args:
            ip (str): IP address being spoofed
            old_mac (str): Previously cached MAC address
            new_mac (str): New MAC address claiming the IP
            timestamp (datetime): Time of detection
        """
        alert = {
            'type': 'ARP_SPOOFING',
            'severity': 'HIGH',
            'timestamp': timestamp.isoformat(),
            'description': f'ARP spoofing detected for IP {ip}',
            'details': {
                'target_ip': ip,
                'original_mac': old_mac,
                'spoofed_mac': new_mac,
                'interface': self.interface
            }
        }
        
        self.handle_alert(alert)
        
        # Update the cache with the new MAC (could be legitimate)
        self.arp_cache[ip]['mac'] = new_mac
        self.arp_cache[ip]['mac_changes'] = self.arp_cache[ip].get('mac_changes', 0) + 1
    
    def check_duplicate_ip(self, ip, mac, timestamp):
        """
        Check for multiple MAC addresses claiming the same IP.
        
        Args:
            ip (str): IP address
            mac (str): MAC address
            timestamp (datetime): Current timestamp
        """
        # Track MAC addresses seen for this IP in the last minute
        key = f"duplicate_ip_{ip}"
        
        # Clean old entries (older than 1 minute)
        self.suspicious_activity[key] = [
            entry for entry in self.suspicious_activity[key]
            if (timestamp - entry['timestamp']).seconds < 60
        ]
        
        # Add current entry
        self.suspicious_activity[key].append({
            'mac': mac,
            'timestamp': timestamp
        })
        
        # Check for duplicates
        unique_macs = set(entry['mac'] for entry in self.suspicious_activity[key])
        
        if len(unique_macs) > 1:
            alert = {
                'type': 'DUPLICATE_IP',
                'severity': 'MEDIUM',
                'timestamp': timestamp.isoformat(),
                'description': f'Multiple MAC addresses claiming IP {ip}',
                'details': {
                    'target_ip': ip,
                    'mac_addresses': list(unique_macs),
                    'interface': self.interface
                }
            }
            self.handle_alert(alert)
    
    def check_arp_storm(self, ip, mac, timestamp):
        """
        Detect ARP storms (rapid ARP requests).
        
        Args:
            ip (str): Source IP
            mac (str): Source MAC
            timestamp (datetime): Current timestamp
        """
        key = f"arp_storm_{mac}"
        
        # Track ARP packets from this MAC in the last 10 seconds
        self.suspicious_activity[key] = [
            entry for entry in self.suspicious_activity[key]
            if (timestamp - entry).seconds < 10
        ]
        
        self.suspicious_activity[key].append(timestamp)
        
        # Alert if more than configured threshold in 10 seconds
        if len(self.suspicious_activity[key]) > ARP_DETECTOR_CONFIG['arp_storm_threshold']:
            alert = {
                'type': 'ARP_STORM',
                'severity': 'MEDIUM',
                'timestamp': timestamp.isoformat(),
                'description': f'ARP storm detected from {mac}',
                'details': {
                    'source_ip': ip,
                    'source_mac': mac,
                    'packet_count': len(self.suspicious_activity[key]),
                    'interface': self.interface
                }
            }
            self.handle_alert(alert)
            
            # Clear the list to avoid repeated alerts
            self.suspicious_activity[key] = []
    
    def check_gateway_spoofing(self):
        """
        Periodically check if the gateway MAC has changed.
        """
        from utils import get_default_gateway
        
        try:
            gateway_ip = get_default_gateway()
            if not gateway_ip:
                return
            
            # Send ARP request to gateway
            from scapy.all import ARP, Ether, srp
            
            arp_request = ARP(pdst=gateway_ip)
            broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
            arp_request_broadcast = broadcast / arp_request
            answered_list = srp(arp_request_broadcast, timeout=2, verbose=False)[0]
            
            if answered_list:
                gateway_mac = answered_list[0][1].hwsrc
                
                # Check if gateway MAC has changed
                if gateway_ip in self.arp_cache:
                    if self.arp_cache[gateway_ip]['mac'] != gateway_mac:
                        alert = {
                            'type': 'GATEWAY_SPOOFING',
                            'severity': 'CRITICAL',
                            'timestamp': datetime.now().isoformat(),
                            'description': f'Gateway ARP spoofing detected',
                            'details': {
                                'gateway_ip': gateway_ip,
                                'original_mac': self.arp_cache[gateway_ip]['mac'],
                                'current_mac': gateway_mac,
                                'interface': self.interface
                            }
                        }
                        self.handle_alert(alert)
                
        except Exception as e:
            if self.verbose:
                print(f"[!] Gateway check error: {str(e)}")
    
    def handle_alert(self, alert):
        """
        Handle security alerts.
        
        Args:
            alert (dict): Alert information
        """
        self.alert_count += 1
        
        # Print alert
        print(f"\n[!] SECURITY ALERT #{self.alert_count}")
        print(f"    Type: {alert['type']}")
        print(f"    Severity: {alert['severity']}")
        print(f"    Time: {alert['timestamp']}")
        print(f"    Description: {alert['description']}")
        
        if self.verbose:
            print("    Details:")
            for key, value in alert['details'].items():
                print(f"      {key}: {value}")
        
        # Save to file if specified
        if self.output_file:
            try:
                with open(self.output_file, 'a') as f:
                    f.write(json.dumps(alert) + '\n')
            except Exception as e:
                print(f"[!] Error writing alert to file: {str(e)}")
        
        # Send system alert (if configured)
        send_alert(alert)
    
    def print_statistics(self):
        """Print current statistics."""
        print(f"\n[*] ARP Cache Statistics:")
        print(f"    Total entries: {len(self.arp_cache)}")
        print(f"    Total alerts: {self.alert_count}")
        
        if self.verbose and self.arp_cache:
            print("\n[*] Current ARP Cache:")
            print(f"{'IP Address':<15} {'MAC Address':<18} {'First Seen':<20} {'Changes'}")
            print("-" * 70)
            
            for ip, info in sorted(self.arp_cache.items()):
                changes = info.get('mac_changes', 0)
                first_seen = info['first_seen'].strftime('%Y-%m-%d %H:%M:%S')
                print(f"{ip:<15} {info['mac']:<18} {first_seen:<20} {changes}")
    
    def start_monitoring(self, duration=0):
        """
        Start ARP monitoring.
        
        Args:
            duration (int): Duration to monitor in seconds (0 for infinite)
        """
        print(f"[*] Starting ARP spoof detection on interface: {self.interface}")
        print(f"[*] Monitoring duration: {'Infinite' if duration == 0 else f'{duration} seconds'}")
        print("[*] Press Ctrl+C to stop\n")
        
        # Start gateway monitoring thread
        gateway_thread = threading.Thread(target=self.gateway_monitor_loop, daemon=True)
        gateway_thread.start()
        
        try:
            # Start packet sniffing
            if duration > 0:
                # Monitor for specific duration
                end_time = time.time() + duration
                
                def stop_filter(packet):
                    return time.time() >= end_time
                
                sniff(
                    iface=self.interface,
                    prn=self.process_arp_packet,
                    filter="arp",
                    stop_filter=stop_filter,
                    timeout=1
                )
            else:
                # Monitor indefinitely
                sniff(
                    iface=self.interface,
                    prn=self.process_arp_packet,
                    filter="arp",
                    timeout=1
                )
                
        except KeyboardInterrupt:
            print("\n[*] Monitoring stopped by user")
        except Exception as e:
            print(f"[!] Monitoring error: {str(e)}")
        finally:
            self.print_statistics()
    
    def gateway_monitor_loop(self):
        """Background thread to periodically check gateway."""
        while True:
            try:
                time.sleep(ARP_DETECTOR_CONFIG['gateway_check_interval'])
                self.check_gateway_spoofing()
            except Exception as e:
                if self.verbose:
                    print(f"[!] Gateway monitor error: {str(e)}")
                time.sleep(10)  # Wait before retrying

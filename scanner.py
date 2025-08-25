"""
LAN Device Scanner Module
Discovers active hosts on the local network using various techniques.
"""

import socket
import threading
import ipaddress
import subprocess
import json
import csv
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from scapy.all import ARP, Ether, srp, get_if_addr, conf
except ImportError:
    print("[!] Error: scapy library not found. Please install it: pip install scapy")
    exit(1)

from utils import get_default_gateway, get_local_network
from config import SCANNER_CONFIG

class LANScanner:
    """LAN Device Scanner for discovering active hosts on the network."""
    
    def __init__(self, network=None, timeout=2, verbose=False):
        """
        Initialize the LAN Scanner.
        
        Args:
            network (str): Network range to scan (e.g., "192.168.1.0/24")
            timeout (int): Timeout for each host scan
            verbose (bool): Enable verbose output
        """
        self.network = network or get_local_network()
        self.timeout = timeout
        self.verbose = verbose
        self.discovered_hosts = []
        
        if self.verbose:
            print(f"[*] Initialized scanner for network: {self.network}")
    
    def ping_host(self, host):
        """
        Ping a single host to check if it's alive.
        
        Args:
            host (str): IP address to ping
            
        Returns:
            dict: Host information if alive, None otherwise
        """
        try:
            # Use system ping command
            result = subprocess.run(
                ['ping', '-c', '1', '-W', str(self.timeout), str(host)],
                capture_output=True,
                text=True,
                timeout=self.timeout + 1
            )
            
            if result.returncode == 0:
                hostname = self.get_hostname(host)
                mac_address = self.get_mac_address(host)
                
                host_info = {
                    'ip': str(host),
                    'hostname': hostname,
                    'mac': mac_address,
                    'method': 'ping',
                    'timestamp': datetime.now().isoformat()
                }
                
                if self.verbose:
                    print(f"[+] Found host: {host} ({hostname}) [{mac_address}]")
                
                return host_info
                
        except (subprocess.TimeoutExpired, Exception) as e:
            if self.verbose:
                print(f"[-] Host {host} not reachable: {str(e)}")
        
        return None
    
    def arp_scan(self, network):
        """
        Perform ARP scan on the network.
        
        Args:
            network (str): Network range to scan
            
        Returns:
            list: List of discovered hosts
        """
        hosts = []
        
        try:
            if self.verbose:
                print(f"[*] Performing ARP scan on {network}")
            
            # Create ARP request
            arp_request = ARP(pdst=network)
            broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
            arp_request_broadcast = broadcast / arp_request
            
            # Send request and receive response
            answered_list = srp(arp_request_broadcast, timeout=self.timeout, verbose=False)[0]
            
            for element in answered_list:
                host_info = {
                    'ip': element[1].psrc,
                    'mac': element[1].hwsrc,
                    'hostname': self.get_hostname(element[1].psrc),
                    'method': 'arp',
                    'timestamp': datetime.now().isoformat()
                }
                hosts.append(host_info)
                
                if self.verbose:
                    print(f"[+] ARP: Found {host_info['ip']} ({host_info['hostname']}) [{host_info['mac']}]")
            
        except Exception as e:
            if self.verbose:
                print(f"[!] ARP scan error: {str(e)}")
        
        return hosts
    
    def tcp_scan(self, host, ports=None):
        """
        Perform TCP port scan on a host to detect services.
        
        Args:
            host (str): IP address to scan
            ports (list): List of ports to scan
            
        Returns:
            list: List of open ports
        """
        if ports is None:
            ports = SCANNER_CONFIG['common_ports']
        
        open_ports = []
        
        for port in ports:
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((str(host), port))
                
                if result == 0:
                    open_ports.append(port)
                    if self.verbose:
                        print(f"[+] {host}:{port} - Open")
                
                sock.close()
                
            except Exception:
                pass
        
        return open_ports
    
    def get_hostname(self, ip):
        """
        Get hostname for an IP address.
        
        Args:
            ip (str): IP address
            
        Returns:
            str: Hostname or "Unknown"
        """
        try:
            hostname = socket.gethostbyaddr(str(ip))[0]
            return hostname
        except (socket.herror, socket.gaierror):
            return "Unknown"
    
    def get_mac_address(self, ip):
        """
        Get MAC address for an IP address using ARP.
        
        Args:
            ip (str): IP address
            
        Returns:
            str: MAC address or "Unknown"
        """
        try:
            # Try ARP request
            arp_request = ARP(pdst=str(ip))
            broadcast = Ether(dst="ff:ff:ff:ff:ff:ff")
            arp_request_broadcast = broadcast / arp_request
            answered_list = srp(arp_request_broadcast, timeout=1, verbose=False)[0]
            
            if answered_list:
                return answered_list[0][1].hwsrc
                
        except Exception:
            pass
        
        return "Unknown"
    
    def scan(self):
        """
        Perform comprehensive network scan.
        
        Returns:
            list: List of discovered hosts
        """
        print(f"[*] Starting LAN scan on network: {self.network}")
        print(f"[*] Timeout: {self.timeout}s")
        
        all_hosts = []
        
        # ARP Scan (faster and more reliable for local network)
        print("[*] Performing ARP scan...")
        arp_hosts = self.arp_scan(self.network)
        all_hosts.extend(arp_hosts)
        
        # Ping sweep for additional discovery
        print("[*] Performing ping sweep...")
        try:
            network = ipaddress.ip_network(self.network, strict=False)
            
            # Use ThreadPoolExecutor for concurrent ping
            with ThreadPoolExecutor(max_workers=SCANNER_CONFIG['max_threads']) as executor:
                # Submit ping tasks
                ping_futures = {
                    executor.submit(self.ping_host, host): host 
                    for host in network.hosts()
                }
                
                # Collect results
                for future in as_completed(ping_futures):
                    result = future.result()
                    if result:
                        # Check if host already discovered by ARP
                        existing_ips = [h['ip'] for h in all_hosts]
                        if result['ip'] not in existing_ips:
                            all_hosts.append(result)
        
        except Exception as e:
            print(f"[!] Ping sweep error: {str(e)}")
        
        # Remove duplicates and sort by IP
        unique_hosts = {}
        for host in all_hosts:
            ip = host['ip']
            if ip not in unique_hosts:
                unique_hosts[ip] = host
            else:
                # Merge information from multiple discovery methods
                if host['mac'] != "Unknown" and unique_hosts[ip]['mac'] == "Unknown":
                    unique_hosts[ip]['mac'] = host['mac']
                if host['hostname'] != "Unknown" and unique_hosts[ip]['hostname'] == "Unknown":
                    unique_hosts[ip]['hostname'] = host['hostname']
        
        self.discovered_hosts = list(unique_hosts.values())
        self.discovered_hosts.sort(key=lambda x: ipaddress.ip_address(x['ip']))
        
        print(f"[*] Scan complete. Found {len(self.discovered_hosts)} active hosts.")
        
        return self.discovered_hosts
    
    def print_results(self, hosts=None):
        """
        Print scan results in a formatted table.
        
        Args:
            hosts (list): List of hosts to print
        """
        if hosts is None:
            hosts = self.discovered_hosts
        
        if not hosts:
            print("[!] No hosts discovered.")
            return
        
        print("\n" + "="*80)
        print("DISCOVERED HOSTS")
        print("="*80)
        print(f"{'IP Address':<15} {'Hostname':<25} {'MAC Address':<18} {'Method'}")
        print("-"*80)
        
        for host in hosts:
            print(f"{host['ip']:<15} {host['hostname']:<25} {host['mac']:<18} {host['method']}")
        
        print("-"*80)
        print(f"Total hosts found: {len(hosts)}")
        print(f"Scan completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    def save_results(self, hosts, filename):
        """
        Save scan results to a file.
        
        Args:
            hosts (list): List of hosts to save
            filename (str): Output filename
        """
        if not hosts:
            print("[!] No hosts to save.")
            return
        
        try:
            # Determine file format from extension
            if filename.lower().endswith('.json'):
                self._save_json(hosts, filename)
            elif filename.lower().endswith('.csv'):
                self._save_csv(hosts, filename)
            else:
                # Default to text format
                self._save_text(hosts, filename)
            
            print(f"[+] Results saved to: {filename}")
            
        except Exception as e:
            print(f"[!] Error saving results: {str(e)}")
    
    def _save_json(self, hosts, filename):
        """Save results in JSON format."""
        scan_data = {
            'scan_info': {
                'network': self.network,
                'timestamp': datetime.now().isoformat(),
                'total_hosts': len(hosts)
            },
            'hosts': hosts
        }
        
        with open(filename, 'w') as f:
            json.dump(scan_data, f, indent=2)
    
    def _save_csv(self, hosts, filename):
        """Save results in CSV format."""
        with open(filename, 'w', newline='') as f:
            writer = csv.DictWriter(f, fieldnames=['ip', 'hostname', 'mac', 'method', 'timestamp'])
            writer.writeheader()
            writer.writerows(hosts)
    
    def _save_text(self, hosts, filename):
        """Save results in text format."""
        with open(filename, 'w') as f:
            f.write(f"LAN Scan Results\n")
            f.write(f"Network: {self.network}\n")
            f.write(f"Scan Date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
            f.write(f"Total Hosts: {len(hosts)}\n\n")
            
            f.write(f"{'IP Address':<15} {'Hostname':<25} {'MAC Address':<18} {'Method'}\n")
            f.write("-"*80 + "\n")
            
            for host in hosts:
                f.write(f"{host['ip']:<15} {host['hostname']:<25} {host['mac']:<18} {host['method']}\n")

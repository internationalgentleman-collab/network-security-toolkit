"""
Utility functions for the Network Security Toolkit.
"""

import os
import sys
import socket
import subprocess
import logging
from datetime import datetime

try:
    from scapy.all import get_if_list, get_if_addr, conf
except ImportError:
    print("[!] Error: scapy library not found. Please install it: pip install scapy")
    exit(1)

def print_banner():
    """Print the application banner."""
    banner = """
╔═══════════════════════════════════════════════════════════════════════════════╗
║                        Network Security Toolkit                              ║
║                                                                               ║
║  LAN Scanner  │  ARP Spoof Detector  │  Traffic Logger                       ║
║                                                                               ║
║  Discover active hosts, detect MITM attacks, analyze network traffic         ║
╚═══════════════════════════════════════════════════════════════════════════════╝
    """
    print(banner)

def setup_logging(verbose=False):
    """
    Setup logging configuration.
    
    Args:
        verbose (bool): Enable verbose logging
    """
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(levelname)s - %(message)s',
        datefmt='%Y-%m-%d %H:%M:%S'
    )

def get_default_interface():
    """
    Get the default network interface.
    
    Returns:
        str: Default network interface name
    """
    try:
        # Try to get the interface used for default route
        if sys.platform.startswith('linux'):
            result = subprocess.run(
                ['ip', 'route', 'show', 'default'],
                capture_output=True,
                text=True
            )
            if result.returncode == 0 and result.stdout:
                # Parse output like: "default via 192.168.1.1 dev wlan0 ..."
                parts = result.stdout.split()
                if 'dev' in parts:
                    dev_index = parts.index('dev')
                    if dev_index + 1 < len(parts):
                        return parts[dev_index + 1]
        
        # Fallback: use scapy's default interface
        return conf.iface
        
    except Exception as e:
        # Last resort: return first available interface
        interfaces = get_if_list()
        for iface in interfaces:
            if iface != 'lo':  # Skip loopback
                return iface
        
        return 'eth0'  # Ultimate fallback

def get_default_gateway():
    """
    Get the default gateway IP address.
    
    Returns:
        str: Default gateway IP address or None
    """
    try:
        if sys.platform.startswith('linux'):
            result = subprocess.run(
                ['ip', 'route', 'show', 'default'],
                capture_output=True,
                text=True
            )
            if result.returncode == 0 and result.stdout:
                # Parse output like: "default via 192.168.1.1 dev wlan0 ..."
                parts = result.stdout.split()
                if 'via' in parts:
                    via_index = parts.index('via')
                    if via_index + 1 < len(parts):
                        return parts[via_index + 1]
        
        # Alternative method using route command
        result = subprocess.run(
            ['route', '-n'],
            capture_output=True,
            text=True
        )
        if result.returncode == 0:
            lines = result.stdout.split('\n')
            for line in lines:
                if line.startswith('0.0.0.0'):
                    parts = line.split()
                    if len(parts) >= 2:
                        return parts[1]
    
    except Exception:
        pass
    
    return None

def get_local_network():
    """
    Get the local network range.
    
    Returns:
        str: Local network in CIDR notation (e.g., "192.168.1.0/24")
    """
    try:
        # Get the default interface
        interface = get_default_interface()
        
        # Get the IP address of the interface
        local_ip = get_if_addr(interface)
        
        if local_ip and local_ip != '127.0.0.1':
            # Assume /24 subnet for most home networks
            ip_parts = local_ip.split('.')
            if len(ip_parts) == 4:
                network = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.0/24"
                return network
    
    except Exception:
        pass
    
    # Default fallback
    return "192.168.1.0/24"

def format_bytes(bytes_value):
    """
    Format bytes into human readable format.
    
    Args:
        bytes_value (int): Number of bytes
        
    Returns:
        str: Formatted string (e.g., "1.2 MB")
    """
    if bytes_value == 0:
        return "0 B"
    
    units = ['B', 'KB', 'MB', 'GB', 'TB']
    unit_index = 0
    size = float(bytes_value)
    
    while size >= 1024 and unit_index < len(units) - 1:
        size /= 1024
        unit_index += 1
    
    return f"{size:.1f} {units[unit_index]}"

def send_alert(alert):
    """
    Send system alert (placeholder for notification system).
    
    Args:
        alert (dict): Alert information
    """
    # This could be extended to send emails, system notifications, etc.
    # For now, just log to a file
    
    try:
        alert_file = "security_alerts.log"
        
        with open(alert_file, 'a') as f:
            timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            f.write(f"[{timestamp}] {alert['type']}: {alert['description']}\n")
    
    except Exception:
        pass  # Fail silently for alerts

def check_root_privileges():
    """
    Check if the script is running with root privileges.
    
    Returns:
        bool: True if running as root, False otherwise
    """
    try:
        return os.geteuid() == 0
    except AttributeError:
        # Windows doesn't have geteuid
        import ctypes
        try:
            return ctypes.windll.shell32.IsUserAnAdmin() != 0
        except (ImportError, AttributeError):
            return False

def validate_network_range(network):
    """
    Validate network range format.
    
    Args:
        network (str): Network range in CIDR notation
        
    Returns:
        bool: True if valid, False otherwise
    """
    try:
        import ipaddress
        ipaddress.ip_network(network, strict=False)
        return True
    except ValueError:
        return False

def get_vendor_from_mac(mac_address):
    """
    Get vendor information from MAC address (simplified version).
    
    Args:
        mac_address (str): MAC address
        
    Returns:
        str: Vendor name or "Unknown"
    """
    # This is a simplified version. In a real implementation,
    # you would use the IEEE OUI database
    
    oui_database = {
        '00:50:56': 'VMware',
        '08:00:27': 'VirtualBox',
        '52:54:00': 'QEMU',
        '00:0C:29': 'VMware',
        '00:1C:14': 'VMware',
        '00:05:69': 'VMware',
        '00:1B:21': 'Intel',
        '00:1E:68': 'Cisco',
        '00:26:BB': 'Cisco',
        'B8:27:EB': 'Raspberry Pi',
        'DC:A6:32': 'Raspberry Pi'
    }
    
    if mac_address and len(mac_address) >= 8:
        oui = mac_address[:8].upper()
        return oui_database.get(oui, "Unknown")
    
    return "Unknown"

def is_private_ip(ip):
    """
    Check if an IP address is in a private range.
    
    Args:
        ip (str): IP address
        
    Returns:
        bool: True if private IP, False otherwise
    """
    try:
        import ipaddress
        ip_obj = ipaddress.ip_address(ip)
        return ip_obj.is_private
    except ValueError:
        return False

def get_network_interfaces():
    """
    Get list of available network interfaces.
    
    Returns:
        list: List of interface names
    """
    try:
        return [iface for iface in get_if_list() if iface != 'lo']
    except Exception:
        return ['eth0', 'wlan0']  # Common defaults

def port_scan(host, ports, timeout=1):
    """
    Simple TCP port scan.
    
    Args:
        host (str): Target host
        ports (list): List of ports to scan
        timeout (int): Connection timeout
        
    Returns:
        list: List of open ports
    """
    open_ports = []
    
    for port in ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            
            if result == 0:
                open_ports.append(port)
            
            sock.close()
            
        except Exception:
            pass
    
    return open_ports

def create_output_directory(directory):
    """
    Create output directory if it doesn't exist.
    
    Args:
        directory (str): Directory path
    """
    try:
        os.makedirs(directory, exist_ok=True)
    except Exception as e:
        print(f"[!] Could not create directory {directory}: {str(e)}")

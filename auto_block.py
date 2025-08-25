#!/usr/bin/env python3
import subprocess
import json
from datetime import datetime

def block_ip(ip_address, reason="Security threat detected"):
    """Block an IP address using iptables"""
    try:
        # Add iptables rule
        subprocess.run(['sudo', 'iptables', '-A', 'INPUT', '-s', ip_address, '-j', 'DROP'], check=True)
        subprocess.run(['sudo', 'iptables', '-A', 'OUTPUT', '-d', ip_address, '-j', 'DROP'], check=True)
        
        # Log the action
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'action': 'BLOCKED',
            'ip': ip_address,
            'reason': reason
        }
        
        with open('/var/log/blocked_devices.log', 'a') as f:
            f.write(json.dumps(log_entry) + '\n')
        
        print(f"[+] Successfully blocked {ip_address}")
        return True
        
    except subprocess.CalledProcessError:
        print(f"[!] Failed to block {ip_address}")
        return False

def unblock_ip(ip_address):
    """Unblock an IP address"""
    try:
        subprocess.run(['sudo', 'iptables', '-D', 'INPUT', '-s', ip_address, '-j', 'DROP'], check=True)
        subprocess.run(['sudo', 'iptables', '-D', 'OUTPUT', '-d', ip_address, '-j', 'DROP'], check=True)
        print(f"[+] Successfully unblocked {ip_address}")
        return True
    except subprocess.CalledProcessError:
        print(f"[!] Failed to unblock {ip_address}")
        return False

if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        if sys.argv[1] == "unblock" and len(sys.argv) > 2:
            unblock_ip(sys.argv[2])
        else:
            block_ip(sys.argv[1], "Manual block")
    else:
        print("Usage: python auto_block.py <IP> or python auto_block.py unblock <IP>")

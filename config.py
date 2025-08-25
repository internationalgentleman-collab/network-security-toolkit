"""
Configuration settings for the Network Security Toolkit.
"""

# LAN Scanner Configuration  
SCANNER_CONFIG = {
    'default_timeout': 2,
    'max_threads': 50,
    'ping_timeout': 1,
    'arp_timeout': 2,
    'default_ports': [22, 23, 53, 80, 135, 139, 443, 445, 993, 995, 1723, 3389, 5900],
    'enable_hostname_lookup': True,
    'enable_mac_lookup': True,
    'enable_vendor_lookup': True
}

# ARP Spoof Detector Configuration
ARP_DETECTOR_CONFIG = {
    'monitoring_interval': 1,
    'cache_timeout': 300,
    'alert_threshold': 3,
    'enable_gateway_monitoring': True,
    'enable_broadcast_monitoring': True,
    'suspicious_change_threshold': 2,
    'max_arp_entries': 1000
}

# Traffic Logger Configuration
TRAFFIC_LOGGER_CONFIG = {
    'default_count': 100,
    'packet_buffer_size': 65536,
    'capture_payload': False,
    'max_packet_size': 1500,
    'enable_dns_resolution': False,
    'save_raw_packets': False
}

# Network Interface Configuration
NETWORK_CONFIG = {
    'auto_detect_interface': True,
    'preferred_interface_types': ['eth', 'wlan', 'en'],
    'exclude_interfaces': ['lo', 'docker', 'veth']
}

# Security Configuration
SECURITY_CONFIG = {
    'require_root': True,
    'enable_logging': True,
    'log_level': 'INFO',
    'max_log_size': '10MB',
    'log_rotation': True
}

# Output Configuration
OUTPUT_CONFIG = {
    'default_format': 'json',
    'supported_formats': ['json', 'csv', 'txt', 'pcap'],
    'pretty_print': True,
    'include_timestamps': True,
    'output_directory': './output'
}

# Alert Configuration
ALERT_CONFIG = {
    'enable_email_alerts': False,
    'enable_file_logging': True,
    'alert_file': 'security_alerts.log',
    'severity_levels': ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'],
    'alert_cooldown': 30
}

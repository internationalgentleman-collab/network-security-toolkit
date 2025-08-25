"""
Terminal-based Network Topology Visualizer
Creates ASCII art network topology visualization for terminal display.
"""

import json
import time
import threading
import math
import os
import sys
from datetime import datetime, timedelta
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Dict, List, Tuple, Optional

from utils import is_private_ip, get_vendor_from_mac

@dataclass
class NetworkNode:
    """Represents a network node/device."""
    ip: str
    mac: str = "Unknown"
    hostname: str = "Unknown"
    vendor: str = "Unknown"
    node_type: str = "host"  # host, router, gateway
    last_seen: datetime = None
    active: bool = True
    x: float = 0.0
    y: float = 0.0
    security_level: str = "normal"  # normal, suspicious, compromised
    
    def __post_init__(self):
        if self.last_seen is None:
            self.last_seen = datetime.now()
        if self.vendor == "Unknown" and self.mac != "Unknown":
            self.vendor = get_vendor_from_mac(self.mac)

@dataclass
class NetworkConnection:
    """Represents a connection between network nodes."""
    source_ip: str
    dest_ip: str
    connection_type: str = "communication"  # communication, attack, arp
    strength: float = 1.0
    last_activity: datetime = None
    packet_count: int = 0
    
    def __post_init__(self):
        if self.last_activity is None:
            self.last_activity = datetime.now()

@dataclass
class SecurityEvent:
    """Represents a security event for visualization."""
    event_type: str
    source_ip: str
    target_ip: str = None
    severity: str = "medium"
    timestamp: datetime = None
    description: str = ""
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()

class TerminalNetworkVisualizer:
    """Terminal-based animated network topology visualizer."""
    
    def __init__(self, title="Network Security Toolkit - Live Topology", update_interval=2.0):
        """
        Initialize the terminal visualizer.
        
        Args:
            title (str): Display title
            update_interval (float): Update interval in seconds
        """
        self.title = title
        self.update_interval = update_interval
        
        # Network data
        self.nodes: Dict[str, NetworkNode] = {}
        self.connections: List[NetworkConnection] = []
        self.security_events: deque = deque(maxlen=50)
        
        # Animation state
        self.running = False
        self.data_lock = threading.Lock()
        self.last_update = datetime.now()
        
        # Display settings
        self.width = 80
        self.height = 24
        self.center_x = self.width // 2
        self.center_y = self.height // 2
        
        # ASCII symbols
        self.symbols = {
            'gateway': '◆',
            'router': '◇',
            'host': '●',
            'unknown': '○',
            'compromised': '◉',
            'suspicious': '◎',
            'connection': '─',
            'attack': '═',
            'vertical': '│',
            'corner_tl': '┌',
            'corner_tr': '┐',
            'corner_bl': '└',
            'corner_br': '┘',
            'horizontal': '─',
            'cross': '┼'
        }
        
        # Colors (ANSI escape codes)
        self.colors = {
            'reset': '\033[0m',
            'red': '\033[91m',
            'green': '\033[92m',
            'yellow': '\033[93m',
            'blue': '\033[94m',
            'magenta': '\033[95m',
            'cyan': '\033[96m',
            'white': '\033[97m',
            'bold': '\033[1m',
            'dim': '\033[2m'
        }
        
        print(f"[*] Terminal network topology visualizer initialized")
    
    def clear_screen(self):
        """Clear terminal screen."""
        os.system('clear' if os.name == 'posix' else 'cls')
    
    def add_node(self, ip: str, mac: str = "Unknown", hostname: str = "Unknown", 
                 node_type: str = "host"):
        """
        Add or update a network node.
        
        Args:
            ip (str): IP address
            mac (str): MAC address
            hostname (str): Hostname
            node_type (str): Node type (host, router, gateway)
        """
        with self.data_lock:
            if ip in self.nodes:
                # Update existing node
                node = self.nodes[ip]
                if mac != "Unknown":
                    node.mac = mac
                if hostname != "Unknown":
                    node.hostname = hostname
                node.last_seen = datetime.now()
                node.active = True
            else:
                # Create new node
                node = NetworkNode(
                    ip=ip,
                    mac=mac,
                    hostname=hostname,
                    node_type=node_type
                )
                self.nodes[ip] = node
                self._position_node(node)
                
                print(f"[+] Added node: {ip} ({hostname}) [{node_type}]")
    
    def add_connection(self, source_ip: str, dest_ip: str, 
                      connection_type: str = "communication"):
        """
        Add or update a connection between nodes.
        
        Args:
            source_ip (str): Source IP address
            dest_ip (str): Destination IP address
            connection_type (str): Connection type
        """
        with self.data_lock:
            # Find existing connection
            existing = None
            for conn in self.connections:
                if ((conn.source_ip == source_ip and conn.dest_ip == dest_ip) or
                    (conn.source_ip == dest_ip and conn.dest_ip == source_ip)):
                    existing = conn
                    break
            
            if existing:
                existing.packet_count += 1
                existing.last_activity = datetime.now()
                if connection_type == "attack":
                    existing.connection_type = "attack"
            else:
                connection = NetworkConnection(
                    source_ip=source_ip,
                    dest_ip=dest_ip,
                    connection_type=connection_type,
                    packet_count=1
                )
                self.connections.append(connection)
    
    def add_security_event(self, event_type: str, source_ip: str, 
                          target_ip: str = None, severity: str = "medium",
                          description: str = ""):
        """
        Add a security event for visualization.
        
        Args:
            event_type (str): Type of security event
            source_ip (str): Source IP address
            target_ip (str): Target IP address (if applicable)
            severity (str): Event severity
            description (str): Event description
        """
        with self.data_lock:
            event = SecurityEvent(
                event_type=event_type,
                source_ip=source_ip,
                target_ip=target_ip,
                severity=severity,
                description=description
            )
            self.security_events.append(event)
            
            # Update node security level
            if source_ip in self.nodes:
                if severity == "high":
                    self.nodes[source_ip].security_level = "compromised"
                elif severity == "medium":
                    self.nodes[source_ip].security_level = "suspicious"
            
            if target_ip and target_ip in self.nodes:
                if severity == "high":
                    self.nodes[target_ip].security_level = "compromised"
                elif severity == "medium":
                    self.nodes[target_ip].security_level = "suspicious"
    
    def _position_node(self, node: NetworkNode):
        """
        Calculate terminal position for a new node.
        
        Args:
            node (NetworkNode): Node to position
        """
        if node.node_type in ['gateway', 'router']:
            # Place gateway/router in center
            node.x = self.center_x
            node.y = self.center_y
        else:
            # Position hosts around the center
            ip_parts = node.ip.split('.')
            if len(ip_parts) == 4:
                angle_seed = int(ip_parts[3])
            else:
                angle_seed = hash(node.ip) % 360
            
            angle = (angle_seed * 10) % 360
            radius = 15  # Distance from center
            
            node.x = self.center_x + int(radius * math.cos(math.radians(angle)))
            node.y = self.center_y + int(radius * math.sin(math.radians(angle)) * 0.5)  # Flatten Y
            
            # Keep within bounds
            node.x = max(5, min(self.width - 5, int(node.x)))
            node.y = max(3, min(self.height - 3, int(node.y)))
    
    def _draw_frame(self):
        """Draw a single frame of the visualization."""
        # Create empty canvas
        canvas = [[' ' for _ in range(self.width)] for _ in range(self.height)]
        
        # Draw border
        for x in range(self.width):
            canvas[0][x] = self.symbols['horizontal']
            canvas[self.height-1][x] = self.symbols['horizontal']
        for y in range(self.height):
            canvas[y][0] = self.symbols['vertical']
            canvas[y][self.width-1] = self.symbols['vertical']
        
        # Corners
        canvas[0][0] = self.symbols['corner_tl']
        canvas[0][self.width-1] = self.symbols['corner_tr']
        canvas[self.height-1][0] = self.symbols['corner_bl']
        canvas[self.height-1][self.width-1] = self.symbols['corner_br']
        
        # Draw connections first (behind nodes)
        current_time = datetime.now()
        for conn in self.connections:
            if (current_time - conn.last_activity).seconds > 30:
                continue
                
            if conn.source_ip in self.nodes and conn.dest_ip in self.nodes:
                source = self.nodes[conn.source_ip]
                dest = self.nodes[conn.dest_ip]
                
                symbol = self.symbols['attack'] if conn.connection_type == 'attack' else self.symbols['connection']
                self._draw_line(canvas, int(source.x), int(source.y), 
                               int(dest.x), int(dest.y), symbol)
        
        # Draw nodes
        for ip, node in self.nodes.items():
            if not node.active:
                continue
                
            x, y = int(node.x), int(node.y)
            if 0 < x < self.width-1 and 0 < y < self.height-1:
                # Choose symbol based on type and security
                if node.security_level == 'compromised':
                    symbol = self.symbols['compromised']
                elif node.security_level == 'suspicious':
                    symbol = self.symbols['suspicious']
                else:
                    symbol = self.symbols.get(node.node_type, self.symbols['host'])
                
                canvas[y][x] = symbol
        
        return canvas
    
    def _draw_line(self, canvas, x1, y1, x2, y2, symbol):
        """
        Draw a line on the canvas between two points.
        
        Args:
            canvas: 2D canvas array
            x1, y1: Start coordinates
            x2, y2: End coordinates
            symbol: Character to draw with
        """
        # Simple line drawing using Bresenham's algorithm
        dx = abs(x2 - x1)
        dy = abs(y2 - y1)
        sx = 1 if x1 < x2 else -1
        sy = 1 if y1 < y2 else -1
        err = dx - dy
        
        x, y = x1, y1
        
        while True:
            if 0 < x < len(canvas[0])-1 and 0 < y < len(canvas)-1:
                if canvas[y][x] == ' ':  # Don't overwrite nodes
                    canvas[y][x] = symbol
            
            if x == x2 and y == y2:
                break
                
            e2 = 2 * err
            if e2 > -dy:
                err -= dy
                x += sx
            if e2 < dx:
                err += dx
                y += sy
    
    def _render_frame(self, canvas):
        """
        Render the canvas to terminal with colors.
        
        Args:
            canvas: 2D canvas array to render
        """
        self.clear_screen()
        
        # Title
        title_line = f" {self.title} "
        padding = (self.width - len(title_line)) // 2
        print(f"{self.colors['bold']}{self.colors['cyan']}{' ' * padding}{title_line}{self.colors['reset']}")
        print()
        
        # Network info
        active_nodes = len([n for n in self.nodes.values() if n.active])
        active_connections = len([c for c in self.connections 
                                if (datetime.now() - c.last_activity).seconds < 30])
        recent_alerts = len([e for e in self.security_events 
                           if (datetime.now() - e.timestamp).seconds < 60])
        
        info_line = f"Nodes: {active_nodes} | Connections: {active_connections} | Recent Alerts: {recent_alerts}"
        info_padding = (self.width - len(info_line)) // 2
        print(f"{self.colors['dim']}{' ' * info_padding}{info_line}{self.colors['reset']}")
        print()
        
        # Render canvas
        for y, row in enumerate(canvas):
            line = ""
            for x, char in enumerate(row):
                colored_char = self._colorize_char(char, x, y)
                line += colored_char
            print(line)
        
        # Legend
        print()
        legend_items = [
            f"{self.colors['green']}{self.symbols['gateway']}{self.colors['reset']} Gateway",
            f"{self.colors['blue']}{self.symbols['host']}{self.colors['reset']} Host", 
            f"{self.colors['yellow']}{self.symbols['suspicious']}{self.colors['reset']} Suspicious",
            f"{self.colors['red']}{self.symbols['compromised']}{self.colors['reset']} Compromised",
            f"{self.colors['red']}{self.symbols['attack']}{self.colors['reset']} Attack"
        ]
        
        legend_line = " | ".join(legend_items)
        print(f"{self.colors['dim']}{legend_line}{self.colors['reset']}")
        
        # Recent security events
        if self.security_events:
            print(f"\n{self.colors['bold']}Recent Security Events:{self.colors['reset']}")
            for event in list(self.security_events)[-3:]:  # Show last 3 events
                age = (datetime.now() - event.timestamp).seconds
                if age < 300:  # Show events from last 5 minutes
                    severity_color = self.colors['red'] if event.severity == 'high' else self.colors['yellow']
                    print(f"  {severity_color}[{age}s ago]{self.colors['reset']} {event.event_type}: {event.source_ip}")
    
    def _colorize_char(self, char, x, y):
        """
        Apply colors to characters based on their type.
        
        Args:
            char: Character to colorize
            x, y: Position coordinates
            
        Returns:
            str: Colored character with ANSI codes
        """
        if char in [self.symbols['corner_tl'], self.symbols['corner_tr'], 
                   self.symbols['corner_bl'], self.symbols['corner_br'],
                   self.symbols['horizontal'], self.symbols['vertical']]:
            return f"{self.colors['dim']}{char}{self.colors['reset']}"
        elif char == self.symbols['gateway']:
            return f"{self.colors['green']}{self.colors['bold']}{char}{self.colors['reset']}"
        elif char == self.symbols['router']:
            return f"{self.colors['cyan']}{self.colors['bold']}{char}{self.colors['reset']}"
        elif char == self.symbols['host']:
            return f"{self.colors['blue']}{char}{self.colors['reset']}"
        elif char == self.symbols['compromised']:
            return f"{self.colors['red']}{self.colors['bold']}{char}{self.colors['reset']}"
        elif char == self.symbols['suspicious']:
            return f"{self.colors['yellow']}{self.colors['bold']}{char}{self.colors['reset']}"
        elif char == self.symbols['attack']:
            return f"{self.colors['red']}{char}{self.colors['reset']}"
        elif char == self.symbols['connection']:
            return f"{self.colors['dim']}{char}{self.colors['reset']}"
        else:
            return char
    
    def start_visualization(self):
        """Start the terminal visualization loop."""
        print(f"[*] Starting terminal network topology visualization...")
        print("[*] Press Ctrl+C to stop")
        
        self.running = True
        
        try:
            while self.running:
                with self.data_lock:
                    canvas = self._draw_frame()
                    self._render_frame(canvas)
                
                time.sleep(self.update_interval)
                
        except KeyboardInterrupt:
            print("\n[*] Visualization stopped by user")
        finally:
            self.running = False
    
    def update_from_scanner_results(self, scan_results: List[Dict]):
        """
        Update visualization with LAN scanner results.
        
        Args:
            scan_results (List[Dict]): Scanner results
        """
        for host in scan_results:
            node_type = 'gateway' if host['ip'].endswith('.1') else 'host'
            self.add_node(
                ip=host['ip'],
                mac=host.get('mac', 'Unknown'),
                hostname=host.get('hostname', 'Unknown'),
                node_type=node_type
            )
    
    def update_from_arp_alert(self, alert: Dict):
        """
        Update visualization with ARP spoof detection alert.
        
        Args:
            alert (Dict): ARP alert data
        """
        severity_map = {
            'LOW': 'low',
            'MEDIUM': 'medium', 
            'HIGH': 'high',
            'CRITICAL': 'high'
        }
        
        severity = severity_map.get(alert.get('severity', 'MEDIUM'), 'medium')
        
        if alert['type'] == 'ARP_SPOOFING':
            details = alert.get('details', {})
            source_ip = details.get('target_ip', '')
            
            self.add_security_event(
                event_type='ARP Spoofing',
                source_ip=source_ip,
                severity=severity,
                description=alert.get('description', '')
            )
            
            # Add attack connection
            if 'spoofed_mac' in details:
                self.add_connection(source_ip, source_ip, 'attack')
    
    def update_from_traffic_data(self, traffic_data: List[Dict]):
        """
        Update visualization with traffic logger data.
        
        Args:
            traffic_data (List[Dict]): Traffic data packets
        """
        for packet in traffic_data:
            if 'ip_src' in packet and 'ip_dst' in packet:
                source_ip = packet['ip_src']
                dest_ip = packet['ip_dst']
                
                # Add nodes if not exists
                self.add_node(source_ip)
                self.add_node(dest_ip)
                
                # Add connection
                self.add_connection(source_ip, dest_ip, 'communication')
    
    def save_topology_data(self, filename: str):
        """
        Save current topology data to JSON file.
        
        Args:
            filename (str): Output filename
        """
        try:
            with self.data_lock:
                topology_data = {
                    "timestamp": datetime.now().isoformat(),
                    "nodes": {},
                    "connections": [],
                    "security_events": []
                }
                
                # Export nodes
                for ip, node in self.nodes.items():
                    topology_data["nodes"][ip] = {
                        "ip": node.ip,
                        "mac": node.mac,
                        "hostname": node.hostname,
                        "vendor": node.vendor,
                        "node_type": node.node_type,
                        "last_seen": node.last_seen.isoformat(),
                        "active": node.active,
                        "position": {"x": node.x, "y": node.y},
                        "security_level": node.security_level
                    }
                
                # Export connections
                for conn in self.connections:
                    topology_data["connections"].append({
                        "source_ip": conn.source_ip,
                        "dest_ip": conn.dest_ip,
                        "connection_type": conn.connection_type,
                        "strength": conn.strength,
                        "last_activity": conn.last_activity.isoformat(),
                        "packet_count": conn.packet_count
                    })
                
                # Export security events
                for event in self.security_events:
                    topology_data["security_events"].append({
                        "event_type": event.event_type,
                        "source_ip": event.source_ip,
                        "target_ip": event.target_ip,
                        "severity": event.severity,
                        "timestamp": event.timestamp.isoformat(),
                        "description": event.description
                    })
                
                with open(filename, 'w') as f:
                    json.dump(topology_data, f, indent=2)
                
                print(f"[+] Topology data saved to: {filename}")
                return True
                
        except Exception as e:
            print(f"[!] Error saving topology data: {str(e)}")
            return False

def create_demo_topology():
    """Create a demo topology with sample data."""
    visualizer = TerminalNetworkVisualizer("Network Security Toolkit - Demo Topology")
    
    # Add sample nodes
    visualizer.add_node("192.168.1.1", "00:1e:68:d4:23:a1", "router.local", "gateway")
    visualizer.add_node("192.168.1.10", "b8:27:eb:a1:c4:56", "desktop-pc", "host") 
    visualizer.add_node("192.168.1.15", "52:54:00:12:34:56", "laptop", "host")
    visualizer.add_node("192.168.1.20", "08:00:27:ab:cd:ef", "server", "host")
    visualizer.add_node("192.168.1.25", "00:0c:29:12:34:56", "unknown-device", "host")
    
    # Add connections
    visualizer.add_connection("192.168.1.10", "192.168.1.1", "communication")
    visualizer.add_connection("192.168.1.15", "192.168.1.1", "communication") 
    visualizer.add_connection("192.168.1.20", "192.168.1.1", "communication")
    visualizer.add_connection("192.168.1.10", "192.168.1.20", "communication")
    
    # Add security events
    visualizer.add_security_event("ARP Spoofing", "192.168.1.25", "192.168.1.1", "high", 
                                 "Suspicious MAC change detected")
    visualizer.add_security_event("Port Scan", "192.168.1.25", "192.168.1.20", "medium",
                                 "Rapid connection attempts detected")
    
    # Add attack connection
    visualizer.add_connection("192.168.1.25", "192.168.1.1", "attack")
    
    return visualizer

if __name__ == "__main__":
    # Demo mode
    print("Starting network topology visualization demo...")
    demo_viz = create_demo_topology()
    demo_viz.start_visualization()

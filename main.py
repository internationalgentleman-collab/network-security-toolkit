#!/usr/bin/env python3
"""
Network Security Toolkit - Main Entry Point
A comprehensive toolkit for LAN scanning, ARP spoof detection, and traffic analysis.
"""

import argparse
import sys
import os
import json
from datetime import datetime

# Import our modules
from scanner import LANScanner
from arp_detector import ARPSpoofDetector
from traffic_logger import TrafficLogger
from terminal_visualizer import TerminalNetworkVisualizer, create_demo_topology
from utils import print_banner, setup_logging

def main():
    """Main function to handle command line arguments and execute tools."""
    
    print_banner()
    
    parser = argparse.ArgumentParser(
        description="Network Security Toolkit - LAN Scanner, ARP Spoof Detector, Traffic Logger",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    subparsers = parser.add_subparsers(dest='tool', help='Available tools')
    subparsers.required = True
    
    # LAN Scanner subparser
    scanner_parser = subparsers.add_parser('scan', help='LAN device scanner')
    scanner_parser.add_argument('--network', '-n', 
                               help='Network range to scan (e.g., 192.168.1.0/24)',
                               required=False)
    scanner_parser.add_argument('--timeout', '-t', type=int, default=2,
                               help='Timeout for each host (default: 2 seconds)')
    scanner_parser.add_argument('--output', '-o',
                               help='Output file for results')
    scanner_parser.add_argument('--verbose', '-v', action='store_true',
                               help='Verbose output')
    
    # ARP Detector subparser
    arp_parser = subparsers.add_parser('arp', help='ARP spoof detector')
    arp_parser.add_argument('--interface', '-i',
                           help='Network interface to monitor')
    arp_parser.add_argument('--duration', '-d', type=int, default=60,
                           help='Monitoring duration in seconds (default: 60)')
    arp_parser.add_argument('--output', '-o',
                           help='Output file for alerts')
    arp_parser.add_argument('--verbose', '-v', action='store_true',
                           help='Verbose output')
    
    # Traffic Logger subparser
    traffic_parser = subparsers.add_parser('traffic', help='Traffic logger/sniffer')
    traffic_parser.add_argument('--interface', '-i',
                               help='Network interface to capture on')
    traffic_parser.add_argument('--count', '-c', type=int, default=100,
                               help='Number of packets to capture (default: 100)')
    traffic_parser.add_argument('--filter', '-f',
                               help='BPF filter (e.g., "tcp port 80")')
    traffic_parser.add_argument('--output', '-o',
                               help='Output file for captured data')
    traffic_parser.add_argument('--format', choices=['json', 'csv', 'pcap'], 
                               default='json',
                               help='Output format (default: json)')
    traffic_parser.add_argument('--verbose', '-v', action='store_true',
                               help='Verbose output')
    
    # Network Visualizer subparser
    viz_parser = subparsers.add_parser('visualize', help='Network topology visualizer')
    viz_parser.add_argument('--demo', action='store_true',
                           help='Run in demo mode with sample data')
    viz_parser.add_argument('--update-interval', type=float, default=2.0,
                           help='Update interval in seconds (default: 2.0)')
    viz_parser.add_argument('--scanner-file',
                           help='Load data from scanner JSON file')
    viz_parser.add_argument('--arp-file', 
                           help='Load alerts from ARP detector log file')
    viz_parser.add_argument('--traffic-file',
                           help='Load data from traffic logger JSON file')
    viz_parser.add_argument('--save-topology',
                           help='Save topology data to file')
    
    args = parser.parse_args()
    
    # Setup logging
    setup_logging(args.verbose if hasattr(args, 'verbose') else False)
    
    try:
        if args.tool == 'scan':
            scanner = LANScanner(
                network=args.network,
                timeout=args.timeout,
                verbose=args.verbose
            )
            results = scanner.scan()
            
            if args.output:
                scanner.save_results(results, args.output)
            else:
                scanner.print_results(results)
                
        elif args.tool == 'arp':
            detector = ARPSpoofDetector(
                interface=args.interface,
                verbose=args.verbose,
                output_file=args.output
            )
            detector.start_monitoring(duration=args.duration)
            
        elif args.tool == 'traffic':
            logger = TrafficLogger(
                interface=args.interface,
                bpf_filter=args.filter,
                verbose=args.verbose
            )
            logger.start_capture(
                count=args.count,
                output_file=args.output,
                output_format=args.format
            )
            
        elif args.tool == 'visualize':
            if args.demo:
                # Demo mode with sample data
                print("[*] Starting demo topology visualization...")
                demo_viz = create_demo_topology()
                demo_viz.start_visualization()
            else:
                # Regular visualization mode
                visualizer = TerminalNetworkVisualizer(
                    update_interval=args.update_interval
                )
                
                # Load existing data if files provided
                if args.scanner_file and os.path.exists(args.scanner_file):
                    try:
                        with open(args.scanner_file, 'r') as f:
                            data = json.load(f)
                            if 'hosts' in data:
                                visualizer.update_from_scanner_results(data['hosts'])
                                print(f"[+] Loaded {len(data['hosts'])} hosts from scanner file")
                    except Exception as e:
                        print(f"[!] Error loading scanner file: {str(e)}")
                
                if args.arp_file and os.path.exists(args.arp_file):
                    try:
                        with open(args.arp_file, 'r') as f:
                            for line in f:
                                line = line.strip()
                                if line:
                                    alert = json.loads(line)
                                    visualizer.update_from_arp_alert(alert)
                        print(f"[+] Loaded ARP alerts from file")
                    except Exception as e:
                        print(f"[!] Error loading ARP file: {str(e)}")
                
                if args.traffic_file and os.path.exists(args.traffic_file):
                    try:
                        with open(args.traffic_file, 'r') as f:
                            data = json.load(f)
                            if 'packets' in data:
                                # Load only recent packets to avoid overwhelming
                                recent = data['packets'][-100:] if len(data['packets']) > 100 else data['packets']
                                visualizer.update_from_traffic_data(recent)
                                print(f"[+] Loaded {len(recent)} recent packets from traffic file")
                    except Exception as e:
                        print(f"[!] Error loading traffic file: {str(e)}")
                
                # Save topology data if requested
                if args.save_topology:
                    def save_on_exit():
                        visualizer.save_topology_data(args.save_topology)
                    
                    import atexit
                    atexit.register(save_on_exit)
                
                # Start visualization
                print("[*] Starting network topology visualization...")
                print("[*] Use Ctrl+C to stop")
                visualizer.start_visualization()
            
    except KeyboardInterrupt:
        print("\n[!] Interrupted by user. Exiting...")
        sys.exit(0)
    except PermissionError:
        print("[!] Error: This tool requires root/administrator privileges.")
        print("    Please run with sudo or as administrator.")
        sys.exit(1)
    except Exception as e:
        print(f"[!] Error: {str(e)}")
        sys.exit(1)

if __name__ == "__main__":
    main()

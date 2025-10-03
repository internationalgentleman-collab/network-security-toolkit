#!/usr/bin/env python3
"""
NetGuard Web Dashboard
Real-time web interface for Network Security Toolkit monitoring
"""

import json
import threading
import time
from datetime import datetime
from flask import Flask, render_template, jsonify, request
from flask_socketio import SocketIO, emit
from flask_cors import CORS

from scanner import LANScanner
from arp_detector import ARPSpoofDetector
from traffic_logger import TrafficLogger
from config import SCANNER_CONFIG
from utils import get_default_interface
import socket

def get_local_ip():
    """Get the local IP address"""
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        return local_ip
    except Exception:
        return "127.0.0.1"

app = Flask(__name__)
app.config['SECRET_KEY'] = 'netguard-security-dashboard-2025'
CORS(app)
socketio = SocketIO(app, cors_allowed_origins="*")

# Global state
dashboard_data = {
    'devices': [],
    'alerts': [],
    'traffic_stats': {
        'packets': 0,
        'bytes': 0,
        'protocols': {}
    },
    'blocked_devices': [],
    'system_status': {
        'scanning': False,
        'monitoring': False,
        'uptime': 0,
        'interface': get_default_interface(),
        'local_ip': get_local_ip()
    }
}

# Threading locks
data_lock = threading.Lock()

# Background monitoring flags
monitoring_active = False
scanning_active = False


@app.route('/')
def index():
    """Serve the dashboard HTML page"""
    return render_template('dashboard.html')


@app.route('/api/status')
def get_status():
    """Get current system status"""
    with data_lock:
        return jsonify(dashboard_data)


@app.route('/api/devices')
def get_devices():
    """Get discovered devices"""
    with data_lock:
        return jsonify({'devices': dashboard_data['devices']})


@app.route('/api/alerts')
def get_alerts():
    """Get security alerts"""
    with data_lock:
        return jsonify({'alerts': dashboard_data['alerts'][-50:]})  # Last 50 alerts


@app.route('/api/traffic')
def get_traffic():
    """Get traffic statistics"""
    with data_lock:
        return jsonify({'traffic': dashboard_data['traffic_stats']})


@app.route('/api/scan', methods=['POST'])
def start_scan():
    """Start a network scan"""
    global scanning_active
    
    data = request.get_json()
    network = data.get('network', None)
    
    def run_scan():
        global scanning_active
        scanning_active = True
        
        with data_lock:
            dashboard_data['system_status']['scanning'] = True
        socketio.emit('status_update', {'scanning': True})
        
        try:
            scanner = LANScanner(network=network, verbose=False)
            results = scanner.scan()
            
            with data_lock:
                dashboard_data['devices'] = results
                dashboard_data['system_status']['scanning'] = False
            
            socketio.emit('scan_complete', {'devices': results})
            socketio.emit('status_update', {'scanning': False})
            
        except Exception as e:
            print(f"Scan error: {e}")
            with data_lock:
                dashboard_data['system_status']['scanning'] = False
            socketio.emit('status_update', {'scanning': False})
        
        scanning_active = False
    
    if not scanning_active:
        thread = threading.Thread(target=run_scan)
        thread.daemon = True
        thread.start()
        return jsonify({'status': 'started'})
    else:
        return jsonify({'status': 'already_running'}), 409


@app.route('/api/monitor/start', methods=['POST'])
def start_monitoring():
    """Start ARP monitoring"""
    global monitoring_active
    
    if monitoring_active:
        return jsonify({'status': 'already_running'}), 409
    
    def run_monitoring():
        global monitoring_active
        monitoring_active = True
        
        with data_lock:
            dashboard_data['system_status']['monitoring'] = True
        socketio.emit('status_update', {'monitoring': True})
        
        # Simulated monitoring (in production, integrate real ARP detector)
        try:
            while monitoring_active:
                time.sleep(5)
                # Emit heartbeat
                socketio.emit('monitoring_heartbeat', {
                    'timestamp': datetime.now().isoformat(),
                    'active': True
                })
        except Exception as e:
            print(f"Monitoring error: {e}")
        finally:
            monitoring_active = False
            with data_lock:
                dashboard_data['system_status']['monitoring'] = False
            socketio.emit('status_update', {'monitoring': False})
    
    thread = threading.Thread(target=run_monitoring)
    thread.daemon = True
    thread.start()
    
    return jsonify({'status': 'started'})


@app.route('/api/monitor/stop', methods=['POST'])
def stop_monitoring():
    """Stop ARP monitoring"""
    global monitoring_active
    monitoring_active = False
    return jsonify({'status': 'stopped'})


@app.route('/api/block/<ip>', methods=['POST'])
def block_device(ip):
    """Block a device by IP address"""
    try:
        import subprocess
        subprocess.run(['sudo', 'iptables', '-A', 'INPUT', '-s', ip, '-j', 'DROP'], check=True)
        subprocess.run(['sudo', 'iptables', '-A', 'OUTPUT', '-d', ip, '-j', 'DROP'], check=True)
        
        with data_lock:
            if ip not in dashboard_data['blocked_devices']:
                dashboard_data['blocked_devices'].append(ip)
        
        socketio.emit('device_blocked', {'ip': ip, 'timestamp': datetime.now().isoformat()})
        
        return jsonify({'status': 'blocked', 'ip': ip})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500


@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    print('Client connected')
    emit('connected', {'data': 'Connected to NetGuard Dashboard'})


@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    print('Client disconnected')


@socketio.on('request_update')
def handle_update_request():
    """Send current data to client"""
    with data_lock:
        emit('data_update', dashboard_data)


def simulate_metrics_update():
    """Background task to simulate metrics updates"""
    while True:
        time.sleep(10)
        
        # Update uptime
        with data_lock:
            dashboard_data['system_status']['uptime'] += 10
        
        # Emit update to all connected clients
        socketio.emit('metrics_update', {
            'timestamp': datetime.now().isoformat(),
            'uptime': dashboard_data['system_status']['uptime']
        })


if __name__ == '__main__':
    print("="*60)
    print("NetGuard Web Dashboard Starting...")
    print("="*60)
    print(f"Interface: {dashboard_data['system_status']['interface']}")
    print(f"Local IP: {dashboard_data['system_status']['local_ip']}")
    print(f"Dashboard URL: http://0.0.0.0:5000")
    print("="*60)
    
    # Start background metrics thread
    metrics_thread = threading.Thread(target=simulate_metrics_update)
    metrics_thread.daemon = True
    metrics_thread.start()
    
    # Run the web server
    socketio.run(app, host='0.0.0.0', port=5000, debug=True, allow_unsafe_werkzeug=True)

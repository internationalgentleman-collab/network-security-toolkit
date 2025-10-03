// NetGuard Dashboard JavaScript
const socket = io();

// State
let devices = [];
let alerts = [];
let blockedDevices = [];
let isScanning = false;
let isMonitoring = false;

// DOM Elements
const deviceCountEl = document.getElementById('device-count');
const alertCountEl = document.getElementById('alert-count');
const blockedCountEl = document.getElementById('blocked-count');
const devicesTableBody = document.getElementById('devices-body');
const alertsContainer = document.getElementById('alerts-container');
const blockedDevicesList = document.getElementById('blocked-devices-list');
const connectionStatus = document.getElementById('connection-status');
const uptimeEl = document.getElementById('uptime');
const interfaceEl = document.getElementById('interface');
const localIpEl = document.getElementById('local-ip');
const scanStatusEl = document.getElementById('scan-status');
const monitorStatusEl = document.getElementById('monitor-status');
const scanBtn = document.getElementById('scan-btn');
const monitorBtn = document.getElementById('monitor-btn');

// Socket.IO Event Handlers
socket.on('connect', () => {
    console.log('Connected to NetGuard server');
    connectionStatus.textContent = '●';
    connectionStatus.classList.add('connected');
    connectionStatus.classList.remove('disconnected');
    loadInitialData();
});

socket.on('disconnect', () => {
    console.log('Disconnected from server');
    connectionStatus.classList.remove('connected');
    connectionStatus.classList.add('disconnected');
});

socket.on('scan_complete', (data) => {
    console.log('Scan complete:', data);
    devices = data.devices || [];
    updateDevicesTable();
    updateStats();
    isScanning = false;
    updateScanButton();
});

socket.on('status_update', (data) => {
    if ('scanning' !== undefined) {
        isScanning = data.scanning;
        updateScanButton();
        scanStatusEl.textContent = data.scanning ? 'Active' : 'Idle';
        scanStatusEl.className = data.scanning ? 'badge active' : 'badge idle';
    }
    if ('monitoring' !== undefined) {
        isMonitoring = data.monitoring;
        updateMonitorButton();
        monitorStatusEl.textContent = data.monitoring ? 'Active' : 'Off';
        monitorStatusEl.className = data.monitoring ? 'badge active' : 'badge idle';
    }
});

socket.on('device_blocked', (data) => {
    console.log('Device blocked:', data);
    if (!blockedDevices.includes(data.ip)) {
        blockedDevices.push(data.ip);
    }
    updateBlockedDevices();
    addAlert({
        type: 'BLOCKED',
        message: `Device ${data.ip} has been blocked`,
        timestamp: data.timestamp,
        severity: 'warning'
    });
});

socket.on('metrics_update', (data) => {
    if (data.uptime) {
        const hours = Math.floor(data.uptime / 3600);
        const minutes = Math.floor((data.uptime % 3600) / 60);
        const seconds = data.uptime % 60;
        uptimeEl.textContent = `Uptime: ${hours}h ${minutes}m ${seconds}s`;
    }
});

socket.on('monitoring_heartbeat', (data) => {
    console.log('Monitoring heartbeat:', data);
});

// Load initial data
async function loadInitialData() {
    try {
        const response = await fetch('/api/status');
        const data = await response.json();
        
        devices = data.devices || [];
        alerts = data.alerts || [];
        blockedDevices = data.blocked_devices || [];
        
        if (data.system_status) {
            interfaceEl.textContent = data.system_status.interface || '-';
            localIpEl.textContent = data.system_status.local_ip || '-';
            isScanning = data.system_status.scanning || false;
            isMonitoring = data.system_status.monitoring || false;
        }
        
        updateDevicesTable();
        updateAlertsDisplay();
        updateBlockedDevices();
        updateStats();
        updateScanButton();
        updateMonitorButton();
    } catch (error) {
        console.error('Error loading initial data:', error);
    }
}

// Update functions
function updateStats() {
    deviceCountEl.textContent = devices.length;
    alertCountEl.textContent = alerts.length;
    blockedCountEl.textContent = blockedDevices.length;
}

function updateDevicesTable() {
    if (devices.length === 0) {
        devicesTableBody.innerHTML = '<tr><td colspan="5" class="empty">No devices discovered yet. Click "Scan Network" to start.</td></tr>';
        return;
    }
    
    devicesTableBody.innerHTML = devices.map(device => `
        <tr>
            <td><strong>${device.ip}</strong></td>
            <td><code>${device.mac || 'Unknown'}</code></td>
            <td>${device.hostname || 'Unknown'}</td>
            <td><span class="badge">${device.method || 'scan'}</span></td>
            <td>
                <button class="btn btn-danger btn-small" onclick="blockDevice('${device.ip}')">
                    Block
                </button>
            </td>
        </tr>
    `).join('');
}

function updateAlertsDisplay() {
    if (alerts.length === 0) {
        alertsContainer.innerHTML = '<p class="empty">No security alerts. Monitoring is active.</p>';
        return;
    }
    
    alertsContainer.innerHTML = alerts.slice(-10).reverse().map(alert => `
        <div class="alert-item ${alert.severity || 'info'}">
            <strong>${alert.type || 'ALERT'}</strong>: ${alert.message || alert.description}
            <div class="alert-time">${formatTimestamp(alert.timestamp)}</div>
        </div>
    `).join('');
}

function updateBlockedDevices() {
    if (blockedDevices.length === 0) {
        blockedDevicesList.innerHTML = '<p class="empty">No devices blocked.</p>';
        return;
    }
    
    blockedDevicesList.innerHTML = blockedDevices.map(ip => `
        <div class="blocked-item">🚫 ${ip}</div>
    `).join('');
}

function updateScanButton() {
    if (isScanning) {
        scanBtn.textContent = 'Scanning...';
        scanBtn.disabled = true;
    } else {
        scanBtn.textContent = 'Scan Network';
        scanBtn.disabled = false;
    }
}

function updateMonitorButton() {
    if (isMonitoring) {
        monitorBtn.textContent = 'Stop Monitoring';
        monitorBtn.classList.remove('btn-success');
        monitorBtn.classList.add('btn-danger');
    } else {
        monitorBtn.textContent = 'Start Monitoring';
        monitorBtn.classList.remove('btn-danger');
        monitorBtn.classList.add('btn-success');
    }
}

// Action functions
async function startScan() {
    if (isScanning) return;
    
    isScanning = true;
    updateScanButton();
    
    try {
        const response = await fetch('/api/scan', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ network: null })
        });
        
        const result = await response.json();
        console.log('Scan started:', result);
    } catch (error) {
        console.error('Error starting scan:', error);
        isScanning = false;
        updateScanButton();
    }
}

async function toggleMonitoring() {
    const endpoint = isMonitoring ? '/api/monitor/stop' : '/api/monitor/start';
    
    try {
        const response = await fetch(endpoint, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
        });
        
        const result = await response.json();
        console.log('Monitoring toggle:', result);
    } catch (error) {
        console.error('Error toggling monitoring:', error);
    }
}

async function blockDevice(ip) {
    if (!confirm(`Are you sure you want to block ${ip}?`)) {
        return;
    }
    
    try {
        const response = await fetch(`/api/block/${ip}`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
        });
        
        const result = await response.json();
        if (result.status === 'blocked') {
            console.log(`Blocked device: ${ip}`);
        }
    } catch (error) {
        console.error('Error blocking device:', error);
        alert('Failed to block device. Make sure you have sudo permissions.');
    }
}

// Helper functions
function addAlert(alert) {
    alerts.push(alert);
    updateAlertsDisplay();
    updateStats();
}

function formatTimestamp(timestamp) {
    if (!timestamp) return 'Just now';
    const date = new Date(timestamp);
    return date.toLocaleString();
}

// Event Listeners
scanBtn.addEventListener('click', startScan);
monitorBtn.addEventListener('click', toggleMonitoring);

// Initialize Chart
const ctx = document.getElementById('traffic-chart');
const trafficChart = new Chart(ctx, {
    type: 'line',
    data: {
        labels: [],
        datasets: [{
            label: 'Packets/sec',
            data: [],
            borderColor: '#667eea',
            backgroundColor: 'rgba(102, 126, 234, 0.1)',
            tension: 0.4
        }]
    },
    options: {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
            legend: {
                display: true
            }
        },
        scales: {
            y: {
                beginAtZero: true
            }
        }
    }
});

// Update chart periodically
setInterval(() => {
    const now = new Date().toLocaleTimeString();
    const value = Math.floor(Math.random() * 100);
    
    trafficChart.data.labels.push(now);
    trafficChart.data.datasets[0].data.push(value);
    
    if (trafficChart.data.labels.length > 20) {
        trafficChart.data.labels.shift();
        trafficChart.data.datasets[0].data.shift();
    }
    
    trafficChart.update();
}, 5000);

console.log('NetGuard Dashboard initialized');

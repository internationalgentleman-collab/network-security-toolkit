#!/bin/bash
cd /root/network-security-toolkit
source venv/bin/activate
python main.py arp --duration 86400 --verbose --output /var/log/security_alerts.log


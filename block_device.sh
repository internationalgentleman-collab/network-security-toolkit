#!/bin/bash
# Block suspicious device
IP=$1
if [ -z "$IP" ]; then
    echo "Usage: $0 <IP_ADDRESS>"
    exit 1
fi

echo "Blocking IP: $IP"
sudo iptables -A INPUT -s $IP -j DROP
sudo iptables -A OUTPUT -d $IP -j DROP
echo "$(date): Blocked $IP" >> /var/log/blocked_devices.log
echo "Device $IP has been blocked!"

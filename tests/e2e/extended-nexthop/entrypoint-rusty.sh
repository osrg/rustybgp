#!/bin/bash
set -e

# Enable IP forwarding (may already be set via docker-compose sysctls)
sysctl -w net.ipv4.ip_forward=1 2>/dev/null || true
sysctl -w net.ipv6.conf.all.forwarding=1 2>/dev/null || true

# Start rustybgpd in the background
rustybgpd -f /etc/rustybgp.yaml &
BGPD_PID=$!

# Wait for gRPC API to become available
MAX_ATTEMPTS=30
for i in $(seq 1 $MAX_ATTEMPTS); do
    if gobgp global 2>/dev/null; then
        echo "rustybgpd gRPC API is ready"
        break
    fi
    if [ "$i" -eq "$MAX_ATTEMPTS" ]; then
        echo "rustybgpd gRPC API not ready after $MAX_ATTEMPTS attempts"
        exit 1
    fi
    sleep 1
done

# Advertise the local client network into BGP so peers learn it
gobgp global rib add 172.30.1.0/24 -a ipv4
echo "Injected 172.30.1.0/24 into BGP RIB"

# Keep container running
wait $BGPD_PID

# P2P Use Cases and Examples

This document provides real-world use cases, deployment scenarios, and practical examples for the Astro P2P networking system.

## Table of Contents

1. [Edge Computing Network](#edge-computing-network)
2. [Container Orchestration](#container-orchestration)
3. [Distributed Monitoring](#distributed-monitoring)
4. [Multi-Region Deployment](#multi-region-deployment)
5. [Development Environment](#development-environment)
6. [IoT Device Management](#iot-device-management)
7. [Hybrid Cloud Setup](#hybrid-cloud-setup)
8. [Disaster Recovery](#disaster-recovery)

---

## Use Case 1: Edge Computing Network

### Scenario
Deploy a distributed edge computing network where multiple edge nodes need to coordinate container workloads and share status information without relying on centralized infrastructure.

### Architecture
```
Internet Cloud
      │
┌─────▼─────┐
│  Gateway   │
│   Node     │
│ (Gateway)  │
└─────┬─────┘
      │
┌─────┼─────────────────┼─────┐
│     │                 │     │
┌─────▼─────┐  ┌────▼────┐  ┌─▼───▼─┐
│ Edge Node │  │Edge Node│  │Edge   │
│    West    │  │ Central │  │ East  │
│ (Retail)   │  │ (Warehouse)│ │(Factory)│
└───────────┘  └─────────┘  └───────┘
```

### Implementation

#### Step 1: Gateway Node Setup
```bash
# Gateway node (central coordination)
export NODE_NAME="gateway-central"
export HOST_IP="203.0.113.10"  # Public IP
export LIBP2P_PORT="9001"
export MNEMONIC="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

# Start gateway node
astro p2p start \
  --node-name "gateway-central" \
  --host-ip "203.0.113.10" \
  --port 9001
```

#### Step 2: Edge Nodes Configuration
```bash
# Edge Node West (Retail Location)
export NODE_NAME="edge-west-retail"
export HOST_IP="192.168.1.100"  # Local IP behind NAT
export LIBP2P_PORT="9002"
export GATEWAY_PEERID="/ip4/203.0.113.10/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"

astro p2p start \
  --node-name "edge-west-retail" \
  --host-ip "192.168.1.100" \
  --bootstrap "/ip4/203.0.113.10/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"

# Edge Node Central (Warehouse)
export NODE_NAME="edge-central-warehouse"
export HOST_IP="10.0.1.50"
export LIBP2P_PORT="9002"

astro p2p start \
  --node-name "edge-central-warehouse" \
  --host-ip "10.0.1.50" \
  --bootstrap "/ip4/203.0.113.10/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"

# Edge Node East (Factory)
export NODE_NAME="edge-east-factory"
export HOST_IP="172.16.0.25"
export LIBP2P_PORT="9002"

astro p2p start \
  --node-name "edge-east-factory" \
  --host-ip "172.16.0.25" \
  --bootstrap "/ip4/203.0.113.10/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"
```

#### Step 3: Container Workload Coordination
```bash
# Retail node publishes inventory updates
astro p2p publish --topic inventory --message '{
  "location": "west-retail",
  "inventory_low": ["product-123", "product-456"],
  "timestamp": "2025-10-05T14:30:00Z",
  "containers_running": 5
}'

# Warehouse node responds with stock levels
astro p2p publish --topic inventory --message '{
  "location": "central-warehouse", 
  "stock_available": {
    "product-123": 150,
    "product-456": 0
  },
  "timestamp": "2025-10-05T14:31:00Z"
}'

# Factory node publishes production status
astro p2p publish --topic production --message '{
  "location": "east-factory",
  "production_queue": ["product-456"],
  "estimated_completion": "2025-10-06T08:00:00Z",
  "factory_containers": ["assembly-line", "quality-control", "packaging"]
}'
```

### Benefits
- **Decentralized Coordination**: No single point of failure
- **Real-time Updates**: Instant inventory and production status sharing
- **Network Resilience**: Continues operating if gateway goes down
- **Scalability**: Easy to add new edge locations

---

## Use Case 2: Container Orchestration

### Scenario
Implement a custom container orchestration system where multiple Docker hosts coordinate container placement and health monitoring through P2P communication.

### Implementation

#### Node Setup Script
```bash
#!/bin/bash
# orchestration_node.sh

NODE_ID="$1"
NODE_TYPE="$2"  # master, worker
HOST_IP="$3"

if [ "$NODE_TYPE" = "master" ]; then
    # Master node (scheduler)
    astro p2p start \
        --node-name "orchestrator-master-${NODE_ID}" \
        --host-ip "${HOST_IP}" \
        --port 9001
else
    # Worker node
    astro p2p start \
        --node-name "orchestrator-worker-${NODE_ID}" \
        --host-ip "${HOST_IP}" \
        --port 9002 \
        --bootstrap "/ip4/203.0.113.10/tcp/9001/p2p/MASTER_PEER_ID"
fi
```

#### Container Deployment Coordination
```bash
# Master publishes deployment request
astro p2p publish --topic deployment --message '{
  "action": "deploy",
  "container": {
    "name": "web-app-v2",
    "image": "nginx:1.21",
    "replicas": 3,
    "resources": {
      "cpu": "500m",
      "memory": "1Gi"
    }
  },
  "placement_strategy": "spread",
  "timestamp": "2025-10-05T15:00:00Z"
}'

# Worker nodes respond with resource availability
astro p2p publish --topic resources --message '{
  "node_id": "worker-01",
  "available_resources": {
    "cpu": "2000m",
    "memory": "4Gi",
    "containers_running": 5
  },
  "can_accept": true,
  "timestamp": "2025-10-05T15:00:30Z"
}'

# Worker confirms container deployment
astro p2p publish --topic deployment --message '{
  "action": "deployed",
  "node_id": "worker-01",
  "container": {
    "name": "web-app-v2",
    "instance_id": "web-app-v2-abc123",
    "status": "running",
    "port": 8080
  },
  "timestamp": "2025-10-05T15:02:00Z"
}'
```

#### Health Monitoring
```bash
# Automated health checking script
#!/bin/bash
while true; do
    # Get container health status
    CONTAINER_STATUS=$(docker ps --format "table {{.Names}}\t{{.Status}}\t{{.Ports}}")
    
    # Publish health update
    astro p2p publish --topic health --message "{
        \"node_id\": \"$(hostname)\",
        \"timestamp\": \"$(date -Iseconds)\",
        \"containers\": $(docker stats --no-stream --format json | jq -s .),
        \"system\": {
            \"cpu_usage\": \"$(top -bn1 | grep 'Cpu(s)' | awk '{print $2}' | sed 's/%us,//g')\",
            \"memory_usage\": \"$(free -h | grep Mem | awk '{print $3}')\",
            \"disk_usage\": \"$(df -h / | tail -1 | awk '{print $5}')\"
        }
    }"
    
    sleep 30
done
```

---

## Use Case 3: Distributed Monitoring

### Scenario
Create a distributed monitoring system where multiple nodes collect metrics and share alerts without requiring a centralized monitoring server.

### Implementation

#### Monitoring Agent Setup
```bash
# monitoring_agent.sh
#!/bin/bash

NODE_NAME="monitor-$(hostname)"
HOST_IP=$(ip route get 8.8.8.8 | awk '{print $7; exit}')

# Start P2P monitoring agent
astro p2p start \
    --node-name "${NODE_NAME}" \
    --host-ip "${HOST_IP}" \
    --bootstrap "${BOOTSTRAP_PEER}"

# Start metrics collection in background
nohup ./collect_metrics.sh > /dev/null 2>&1 &
nohup ./alert_processor.sh > /dev/null 2>&1 &
```

#### Metrics Collection Script
```bash
# collect_metrics.sh
#!/bin/bash

while true; do
    # Collect system metrics
    CPU_USAGE=$(top -bn1 | grep 'Cpu(s)' | awk '{print $2}' | sed 's/%us,//g')
    MEM_USAGE=$(free | grep Mem | awk '{printf "%.1f", $3/$2 * 100.0}')
    DISK_USAGE=$(df / | tail -1 | awk '{print $5}' | sed 's/%//g')
    LOAD_AVG=$(uptime | awk -F'load average:' '{print $2}' | cut -d, -f1 | xargs)
    
    # Collect container metrics
    CONTAINER_COUNT=$(docker ps -q | wc -l)
    DOCKER_STATS=$(docker stats --no-stream --format json | jq -s .)
    
    # Publish comprehensive metrics
    astro p2p publish --topic metrics --message "{
        \"node_id\": \"$(hostname)\",
        \"timestamp\": \"$(date -Iseconds)\",
        \"system_metrics\": {
            \"cpu_usage_percent\": ${CPU_USAGE:-0},
            \"memory_usage_percent\": ${MEM_USAGE:-0},
            \"disk_usage_percent\": ${DISK_USAGE:-0},
            \"load_average\": \"${LOAD_AVG}\",
            \"uptime_seconds\": $(cat /proc/uptime | cut -d' ' -f1 | cut -d'.' -f1)
        },
        \"container_metrics\": {
            \"total_containers\": ${CONTAINER_COUNT},
            \"container_stats\": ${DOCKER_STATS}
        },
        \"network_metrics\": {
            \"bytes_in\": $(cat /sys/class/net/eth0/statistics/rx_bytes),
            \"bytes_out\": $(cat /sys/class/net/eth0/statistics/tx_bytes)
        }
    }"
    
    sleep 60  # Collect metrics every minute
done
```

#### Alert Processing
```bash
# alert_processor.sh
#!/bin/bash

check_thresholds() {
    local cpu_threshold=80
    local mem_threshold=85
    local disk_threshold=90
    
    CPU_USAGE=$(top -bn1 | grep 'Cpu(s)' | awk '{print $2}' | sed 's/%us,//g' | cut -d'.' -f1)
    MEM_USAGE=$(free | grep Mem | awk '{printf "%.0f", $3/$2 * 100.0}')
    DISK_USAGE=$(df / | tail -1 | awk '{print $5}' | sed 's/%//g')
    
    # Check CPU threshold
    if [ "${CPU_USAGE:-0}" -gt "$cpu_threshold" ]; then
        astro p2p publish --topic alerts --message "{
            \"alert_type\": \"cpu_high\",
            \"node_id\": \"$(hostname)\",
            \"severity\": \"warning\",
            \"value\": ${CPU_USAGE},
            \"threshold\": ${cpu_threshold},
            \"message\": \"High CPU usage detected: ${CPU_USAGE}%\",
            \"timestamp\": \"$(date -Iseconds)\"
        }"
    fi
    
    # Check Memory threshold
    if [ "${MEM_USAGE:-0}" -gt "$mem_threshold" ]; then
        astro p2p publish --topic alerts --message "{
            \"alert_type\": \"memory_high\",
            \"node_id\": \"$(hostname)\",
            \"severity\": \"warning\",
            \"value\": ${MEM_USAGE},
            \"threshold\": ${mem_threshold},
            \"message\": \"High memory usage detected: ${MEM_USAGE}%\",
            \"timestamp\": \"$(date -Iseconds)\"
        }"
    fi
    
    # Check Disk threshold
    if [ "${DISK_USAGE:-0}" -gt "$disk_threshold" ]; then
        astro p2p publish --topic alerts --message "{
            \"alert_type\": \"disk_high\",
            \"node_id\": \"$(hostname)\",
            \"severity\": \"critical\",
            \"value\": ${DISK_USAGE},
            \"threshold\": ${disk_threshold},
            \"message\": \"High disk usage detected: ${DISK_USAGE}%\",
            \"timestamp\": \"$(date -Iseconds)\"
        }"
    fi
}

while true; do
    check_thresholds
    sleep 300  # Check every 5 minutes
done
```

---

## Use Case 4: Multi-Region Deployment

### Scenario
Deploy applications across multiple geographic regions with automatic failover and load balancing coordination through P2P communication.

### Architecture
```
┌─────────────────────────────────────────────────────────────┐
│                    Global P2P Network                       │
├─────────────────┬─────────────────┬─────────────────────────┤
│   US-West       │    US-East      │      EU-Central         │
│  (Primary)      │   (Secondary)   │      (Secondary)        │
│                 │                 │                         │
│ ┌─────────────┐ │ ┌─────────────┐ │ ┌─────────────────────┐ │
│ │   Gateway   │ │ │   Gateway   │ │ │      Gateway        │ │
│ │    Node     │ │ │    Node     │ │ │       Node          │ │
│ └─────────────┘ │ └─────────────┘ │ └─────────────────────┘ │
│        │        │        │        │           │             │
│ ┌──────┴──────┐ │ ┌──────┴──────┐ │ ┌─────────┴───────────┐ │
│ │ App Servers │ │ │ App Servers │ │ │     App Servers     │ │
│ │   (3 nodes) │ │ │   (2 nodes) │ │ │      (2 nodes)      │ │
│ └─────────────┘ │ └─────────────┘ │ └─────────────────────┘ │
└─────────────────┴─────────────────┴─────────────────────────┘
```

### Implementation

#### Region Configuration
```bash
# deploy_region.sh
#!/bin/bash

REGION="$1"  # us-west, us-east, eu-central
ROLE="$2"    # primary, secondary

case "$REGION" in
    "us-west")
        GATEWAY_IP="203.0.113.10"
        REGION_CODE="usw"
        ;;
    "us-east")
        GATEWAY_IP="198.51.100.20"
        REGION_CODE="use"
        BOOTSTRAP_PEER="/ip4/203.0.113.10/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"
        ;;
    "eu-central")
        GATEWAY_IP="192.0.2.30"
        REGION_CODE="euc"
        BOOTSTRAP_PEER="/ip4/203.0.113.10/tcp/9001/p2p/12D3KooWJSMKigKLzehhhmppTjX7iQprA7558uU52hqvKqyjbELf"
        ;;
esac

# Start regional gateway
if [ "$ROLE" = "primary" ]; then
    astro p2p start \
        --node-name "gateway-${REGION_CODE}" \
        --host-ip "${GATEWAY_IP}" \
        --port 9001
else
    astro p2p start \
        --node-name "gateway-${REGION_CODE}" \
        --host-ip "${GATEWAY_IP}" \
        --port 9001 \
        --bootstrap "${BOOTSTRAP_PEER}"
fi
```

#### Health Check and Failover
```bash
# regional_health_monitor.sh
#!/bin/bash

REGION="$1"
PRIMARY_REGION="us-west"

monitor_region_health() {
    while true; do
        # Get local application health
        LOCAL_HEALTH=$(curl -s http://localhost:8080/health | jq -r '.status')
        APP_CONTAINER_COUNT=$(docker ps --filter "label=app=main" --format "{{.Names}}" | wc -l)
        
        # Publish regional status
        astro p2p publish --topic regional-status --message "{
            \"region\": \"${REGION}\",
            \"role\": \"$(cat /etc/astro/role)\",
            \"health_status\": \"${LOCAL_HEALTH}\",
            \"containers_running\": ${APP_CONTAINER_COUNT},
            \"timestamp\": \"$(date -Iseconds)\",
            \"load_balancer\": {
                \"active_connections\": $(netstat -an | grep :80 | grep ESTABLISHED | wc -l),
                \"requests_per_minute\": $(tail -1000 /var/log/nginx/access.log | grep \"$(date '+%d/%b/%Y:%H:%M')\" | wc -l)
            }
        }"
        
        # Check if we should promote to primary
        if [ "${REGION}" != "${PRIMARY_REGION}" ] && [ "${LOCAL_HEALTH}" = "healthy" ]; then
            check_primary_health
        fi
        
        sleep 30
    done
}

check_primary_health() {
    # This would implement logic to detect if primary region is down
    # and coordinate promotion to primary role
    PRIMARY_LAST_SEEN=$(astro p2p peers | grep "${PRIMARY_REGION}" | grep "Last Seen" || echo "Never")
    
    if [[ "$PRIMARY_LAST_SEEN" == *"5 minutes ago"* ]] || [[ "$PRIMARY_LAST_SEEN" == "Never" ]]; then
        echo "Primary region appears down, initiating failover..."
        astro p2p publish --topic failover --message "{
            \"action\": \"promote_to_primary\",
            \"region\": \"${REGION}\",
            \"reason\": \"primary_region_unavailable\",
            \"timestamp\": \"$(date -Iseconds)\"
        }"
    fi
}

monitor_region_health
```

#### Load Balancing Coordination
```bash
# load_balancer_coordinator.sh
#!/bin/bash

update_load_balancer() {
    # Get current region status from P2P network
    ACTIVE_REGIONS=$(astro p2p publish --topic query-regions --message '{"query": "active_regions"}')
    
    # Update load balancer configuration based on active regions
    cat > /etc/nginx/conf.d/upstream.conf << EOF
upstream app_servers {
    # This would be dynamically updated based on P2P region status
    server us-west.example.com:80 weight=3;
    server us-east.example.com:80 weight=2 backup;
    server eu-central.example.com:80 weight=2 backup;
}
EOF
    
    # Reload nginx configuration
    nginx -s reload
    
    # Publish load balancer update
    astro p2p publish --topic load-balancer --message "{
        \"action\": \"configuration_updated\",
        \"timestamp\": \"$(date -Iseconds)\",
        \"active_upstreams\": $(cat /etc/nginx/conf.d/upstream.conf | grep server | wc -l)
    }"
}

# Monitor for region changes
while true; do
    update_load_balancer
    sleep 120
done
```

---

## Use Case 5: Development Environment

### Scenario
Create a collaborative development environment where multiple developers can share container services and coordinate development resources.

### Implementation

#### Developer Workstation Setup
```bash
# dev_workstation.sh
#!/bin/bash

DEVELOPER_NAME="$1"
PROJECT_NAME="$2"

# Start P2P development node
astro p2p start \
    --node-name "dev-${DEVELOPER_NAME}" \
    --host-ip "$(ip route get 1.1.1.1 | awk '{print $7; exit}')" \
    --port 9002 \
    --bootstrap "/ip4/dev-gateway.company.com/tcp/9001/p2p/DEV_GATEWAY_PEER_ID"

# Publish development environment status
astro p2p publish --topic dev-env --message "{
    \"developer\": \"${DEVELOPER_NAME}\",
    \"project\": \"${PROJECT_NAME}\",
    \"environment\": \"development\",
    \"services\": $(docker-compose ps --services | jq -R -s -c 'split(\"\n\")[:-1]'),
    \"ports_exposed\": $(docker ps --format \"{{.Ports}}\" | grep -o '0.0.0.0:[0-9]*' | cut -d: -f2 | jq -R -s -c 'split(\"\n\")[:-1]'),
    \"timestamp\": \"$(date -Iseconds)\"
}"
```

#### Service Discovery for Developers
```bash
# dev_service_discovery.sh
#!/bin/bash

discover_services() {
    echo "🔍 Discovering development services..."
    
    # Query available services from other developers
    astro p2p publish --topic service-query --message "{
        \"query_type\": \"available_services\",
        \"requester\": \"$(whoami)\",
        \"timestamp\": \"$(date -Iseconds)\"
    }"
    
    # This would typically listen for responses and update local service registry
    echo "📋 Available development services:"
    echo "  - Database (PostgreSQL): dev-alice:5432"
    echo "  - Redis Cache: dev-bob:6379"
    echo "  - API Gateway: dev-charlie:8080"
    echo "  - Message Queue: dev-diana:5672"
}

share_service() {
    local service_name="$1"
    local service_port="$2"
    local service_type="$3"
    
    astro p2p publish --topic service-share --message "{
        \"action\": \"share_service\",
        \"service\": {
            \"name\": \"${service_name}\",
            \"type\": \"${service_type}\",
            \"port\": ${service_port},
            \"host\": \"$(hostname)\",
            \"developer\": \"$(whoami)\",
            \"access_url\": \"http://$(hostname):${service_port}\"
        },
        \"timestamp\": \"$(date -Iseconds)\"
    }"
    
    echo "📡 Shared ${service_name} (${service_type}) on port ${service_port}"
}

# Example usage
discover_services
share_service "postgres-dev" 5432 "database"
share_service "redis-cache" 6379 "cache"
```

#### Resource Coordination
```bash
# dev_resource_coordinator.sh
#!/bin/bash

request_resource() {
    local resource_type="$1"
    local duration="$2"
    
    astro p2p publish --topic resource-request --message "{
        \"request_type\": \"${resource_type}\",
        \"requester\": \"$(whoami)\",
        \"duration_minutes\": ${duration},
        \"timestamp\": \"$(date -Iseconds)\",
        \"details\": {
            \"reason\": \"Performance testing\",
            \"estimated_load\": \"high\",
            \"shared_access\": false
        }
    }"
}

respond_to_resource_request() {
    # This would be triggered by incoming resource requests
    astro p2p publish --topic resource-response --message "{
        \"response_type\": \"gpu_cluster\",
        \"provider\": \"$(whoami)\",
        \"status\": \"available\",
        \"access_details\": {
            \"ssh_host\": \"dev-gpu-01.company.com\",
            \"ssh_port\": 22,
            \"username\": \"shared-dev\",
            \"available_until\": \"$(date -d '+2 hours' -Iseconds)\"
        },
        \"timestamp\": \"$(date -Iseconds)\"
    }"
}

# Example: Request GPU cluster for 2 hours
request_resource "gpu_cluster" 120
```

---

## Use Case 6: IoT Device Management

### Scenario
Manage a network of IoT devices running containerized applications, with automatic discovery, configuration updates, and health monitoring.

### Implementation

#### IoT Gateway Setup
```bash
# iot_gateway.sh
#!/bin/bash

LOCATION="$1"  # warehouse, factory, office
GATEWAY_ID="iot-gw-${LOCATION}-$(date +%s)"

# Start IoT gateway P2P node
astro p2p start \
    --node-name "${GATEWAY_ID}" \
    --host-ip "$(ip route get 1.1.1.1 | awk '{print $7; exit}')" \
    --port 9002 \
    --bootstrap "${IOT_BOOTSTRAP_PEER}"

# Start device discovery service
nohup ./iot_device_scanner.sh "$LOCATION" > /dev/null 2>&1 &

# Start configuration service
nohup ./iot_config_service.sh "$LOCATION" > /dev/null 2>&1 &
```

#### Device Discovery and Registration
```bash
# iot_device_scanner.sh
#!/bin/bash

LOCATION="$1"

scan_for_devices() {
    # Scan local network for IoT devices
    nmap -sn 192.168.1.0/24 | grep -E "Nmap scan report" | awk '{print $5}' | while read device_ip; do
        # Check if device is running Docker and Astro
        if nc -z -w5 "$device_ip" 2376 2>/dev/null; then
            register_device "$device_ip"
        fi
    done
}

register_device() {
    local device_ip="$1"
    
    # Get device information
    DEVICE_INFO=$(ssh "root@${device_ip}" "docker system info --format json" 2>/dev/null)
    
    if [ $? -eq 0 ]; then
        # Publish device registration
        astro p2p publish --topic iot-discovery --message "{
            \"action\": \"device_discovered\",
            \"location\": \"${LOCATION}\",
            \"device\": {
                \"ip\": \"${device_ip}\",
                \"hostname\": \"$(ssh root@${device_ip} hostname 2>/dev/null)\",
                \"docker_info\": ${DEVICE_INFO},
                \"discovery_timestamp\": \"$(date -Iseconds)\"
            }
        }"
        
        echo "📱 Registered IoT device: ${device_ip}"
    fi
}

while true; do
    scan_for_devices
    sleep 300  # Scan every 5 minutes
done
```

#### Remote Configuration Updates
```bash
# iot_config_service.sh
#!/bin/bash

LOCATION="$1"

update_device_config() {
    local device_ip="$1"
    local config_update="$2"
    
    # Deploy configuration update to device
    scp "${config_update}" "root@${device_ip}:/tmp/update.json"
    ssh "root@${device_ip}" "docker-compose -f /tmp/update.json up -d"
    
    # Publish configuration status
    astro p2p publish --topic iot-config --message "{
        \"action\": \"configuration_updated\",
        \"device_ip\": \"${device_ip}\",
        \"location\": \"${LOCATION}\",
        \"config_version\": \"$(cat ${config_update} | jq -r '.version')\",
        \"status\": \"applied\",
        \"timestamp\": \"$(date -Iseconds)\"
    }"
}

push_firmware_update() {
    local device_pattern="$1"
    local firmware_image="$2"
    
    # Find matching devices and push update
    astro p2p publish --topic iot-firmware --message "{
        \"action\": \"firmware_update_available\",
        \"target_pattern\": \"${device_pattern}\",
        \"firmware\": {
            \"image\": \"${firmware_image}\",
            \"version\": \"$(docker image inspect ${firmware_image} | jq -r '.[0].Config.Labels.version')\",
            \"checksum\": \"$(docker image inspect ${firmware_image} | jq -r '.[0].Id')\"
        },
        \"location\": \"${LOCATION}\",
        \"timestamp\": \"$(date -Iseconds)\"
    }"
}

# Example configuration updates
cat > /tmp/sensor-config-v2.json << EOF
{
    "version": "2.1.0",
    "services": {
        "temperature-sensor": {
            "image": "iot/temperature-sensor:v2.1.0",
            "environment": {
                "SAMPLE_RATE": "30",
                "UPLOAD_INTERVAL": "300"
            },
            "restart": "unless-stopped"
        },
        "data-collector": {
            "image": "iot/data-collector:v1.5.0",
            "volumes": [
                "/data:/app/data"
            ],
            "restart": "unless-stopped"
        }
    }
}
EOF

# Push configuration to temperature sensors
update_device_config "192.168.1.101" "/tmp/sensor-config-v2.json"

# Push firmware update to all sensor devices
push_firmware_update "*sensor*" "iot/sensor-firmware:v2.1.0"
```

#### IoT Device Health Monitoring
```bash
# iot_health_monitor.sh
#!/bin/bash

collect_iot_metrics() {
    # This runs on each IoT device
    while true; do
        # Collect device-specific metrics
        TEMPERATURE=$(cat /sys/class/thermal/thermal_zone0/temp 2>/dev/null | awk '{print $1/1000}')
        CPU_USAGE=$(top -bn1 | grep 'Cpu(s)' | awk '{print $2}' | sed 's/%us,//g')
        MEMORY_MB=$(free -m | grep Mem | awk '{print $3}')
        DISK_USAGE=$(df / | tail -1 | awk '{print $5}' | sed 's/%//g')
        
        # Get container status
        CONTAINER_STATUS=$(docker ps --format json | jq -s .)
        
        # Publish IoT device metrics
        astro p2p publish --topic iot-metrics --message "{
            \"device\": {
                \"hostname\": \"$(hostname)\",
                \"ip\": \"$(ip route get 1.1.1.1 | awk '{print $7; exit}')\",
                \"location\": \"${IOT_LOCATION}\",
                \"device_type\": \"${IOT_DEVICE_TYPE}\"
            },
            \"metrics\": {
                \"temperature_celsius\": ${TEMPERATURE:-0},
                \"cpu_usage_percent\": ${CPU_USAGE:-0},
                \"memory_usage_mb\": ${MEMORY_MB:-0},
                \"disk_usage_percent\": ${DISK_USAGE:-0},
                \"uptime_seconds\": $(cat /proc/uptime | cut -d' ' -f1 | cut -d'.' -f1)
            },
            \"containers\": ${CONTAINER_STATUS},
            \"timestamp\": \"$(date -Iseconds)\"
        }"
        
        sleep 60
    done
}

# Set device environment
export IOT_LOCATION="warehouse-A"
export IOT_DEVICE_TYPE="environmental-sensor"

collect_iot_metrics
```

---

## Use Case 7: Hybrid Cloud Setup

### Scenario
Create a hybrid cloud deployment where on-premises infrastructure coordinates with cloud-based resources through P2P networking.

### Implementation

#### On-Premises Gateway
```bash
# on_premises_gateway.sh
#!/bin/bash

# Start on-premises P2P gateway
export NODE_NAME="onprem-gateway"
export HOST_IP="203.0.113.100"  # Public IP of on-premises
export LIBP2P_PORT="9001"
export MNEMONIC="your-onpremises-mnemonic-here-twelve-words-total-for-deterministic-peer-generation"

astro p2p start \
    --node-name "onprem-gateway" \
    --host-ip "203.0.113.100" \
    --port 9001

# Publish on-premises capabilities
astro p2p publish --topic hybrid-cloud --message "{
    \"node_type\": \"on_premises_gateway\",
    \"location\": \"datacenter_primary\",
    \"capabilities\": {
        \"compute_nodes\": 20,
        \"total_cpu_cores\": 800,
        \"total_memory_gb\": 1600,
        \"storage_tb\": 100,
        \"gpu_nodes\": 4,
        \"network_bandwidth_gbps\": 10
    },
    \"services\": [
        \"database_cluster\",
        \"file_storage\",
        \"internal_apis\",
        \"monitoring_stack\"
    ],
    \"timestamp\": \"$(date -Iseconds)\"
}"
```

#### Cloud Gateway (AWS)
```bash
# cloud_gateway_aws.sh
#!/bin/bash

# Get AWS instance metadata
INSTANCE_ID=$(curl -s http://169.254.169.254/latest/meta-data/instance-id)
REGION=$(curl -s http://169.254.169.254/latest/meta-data/placement/region)
PUBLIC_IP=$(curl -s http://169.254.169.254/latest/meta-data/public-ipv4)

# Start cloud P2P gateway
astro p2p start \
    --node-name "cloud-aws-${REGION}" \
    --host-ip "${PUBLIC_IP}" \
    --port 9001 \
    --bootstrap "/ip4/203.0.113.100/tcp/9001/p2p/ON_PREM_PEER_ID"

# Publish cloud capabilities
astro p2p publish --topic hybrid-cloud --message "{
    \"node_type\": \"cloud_gateway\",
    \"provider\": \"aws\",
    \"region\": \"${REGION}\",
    \"instance_id\": \"${INSTANCE_ID}\",
    \"capabilities\": {
        \"auto_scaling\": true,
        \"max_instances\": 100,
        \"instance_types\": [\"t3.micro\", \"t3.small\", \"t3.medium\", \"c5.large\"],
        \"storage\": \"elastic\",
        \"network_bandwidth\": \"up_to_10gbps\"
    },
    \"services\": [
        \"web_frontend\",
        \"api_gateway\",
        \"cdn\",
        \"elastic_search\"
    ],
    \"cost_optimization\": {
        \"spot_instances\": true,
        \"reserved_capacity\": 0.3
    },
    \"timestamp\": \"$(date -Iseconds)\"
}"
```

#### Workload Distribution
```bash
# workload_distributor.sh
#!/bin/bash

distribute_workload() {
    local workload_type="$1"
    local requirements="$2"
    
    case "$workload_type" in
        "database")
            # Keep databases on-premises for security/compliance
            astro p2p publish --topic workload-placement --message "{
                \"workload\": \"${workload_type}\",
                \"placement_decision\": \"on_premises\",
                \"reason\": \"data_compliance_requirements\",
                \"requirements\": ${requirements},
                \"timestamp\": \"$(date -Iseconds)\"
            }"
            deploy_to_onprem "$workload_type" "$requirements"
            ;;
        "web_frontend")
            # Deploy web frontends to cloud for scalability
            astro p2p publish --topic workload-placement --message "{
                \"workload\": \"${workload_type}\",
                \"placement_decision\": \"cloud_aws\",
                \"reason\": \"scalability_and_global_reach\",
                \"requirements\": ${requirements},
                \"timestamp\": \"$(date -Iseconds)\"
            }"
            deploy_to_cloud "$workload_type" "$requirements"
            ;;
        "batch_processing")
            # Use cloud for burst capacity
            astro p2p publish --topic workload-placement --message "{
                \"workload\": \"${workload_type}\",
                \"placement_decision\": \"hybrid\",
                \"reason\": \"cost_optimization_burst_capacity\",
                \"requirements\": ${requirements},
                \"timestamp\": \"$(date -Iseconds)\"
            }"
            deploy_hybrid "$workload_type" "$requirements"
            ;;
    esac
}

deploy_to_onprem() {
    local workload="$1"
    local requirements="$2"
    
    echo "🏢 Deploying ${workload} to on-premises infrastructure"
    # Implementation would include Docker deployment to on-prem nodes
}

deploy_to_cloud() {
    local workload="$1"
    local requirements="$2"
    
    echo "☁️ Deploying ${workload} to cloud infrastructure"
    # Implementation would include cloud-specific deployment
}

deploy_hybrid() {
    local workload="$1"
    local requirements="$2"
    
    echo "🔄 Deploying ${workload} using hybrid approach"
    # Implementation would coordinate between on-prem and cloud
}

# Example workload distributions
distribute_workload "database" '{"cpu": 4, "memory": "16GB", "storage": "1TB", "type": "postgresql"}'
distribute_workload "web_frontend" '{"replicas": 5, "cpu": 1, "memory": "2GB", "type": "nginx"}'
distribute_workload "batch_processing" '{"cpu": 16, "memory": "64GB", "duration": "2h", "type": "data_analysis"}'
```

#### Cost Optimization Coordinator
```bash
# cost_optimizer.sh
#!/bin/bash

optimize_costs() {
    while true; do
        # Analyze current resource usage
        ONPREM_USAGE=$(get_onprem_usage)
        CLOUD_USAGE=$(get_cloud_usage)
        
        # Make optimization decisions
        if [ "$ONPREM_USAGE" -lt 60 ] && [ "$CLOUD_USAGE" -gt 80 ]; then
            # Move workloads from cloud to on-prem
            astro p2p publish --topic cost-optimization --message "{
                \"action\": \"migrate_to_onprem\",
                \"reason\": \"underutilized_onprem_capacity\",
                \"expected_savings\": \"$((CLOUD_USAGE * 100))_dollars_per_month\",
                \"workloads_to_migrate\": [\"batch-jobs\", \"development-environments\"],
                \"timestamp\": \"$(date -Iseconds)\"
            }"
        fi
        
        # Check for spot instance opportunities
        if [ "$(get_spot_price)" -lt "$(get_ondemand_price)" ]; then
            astro p2p publish --topic cost-optimization --message "{
                \"action\": \"use_spot_instances\",
                \"savings_percent\": \"$(calculate_spot_savings)\",
                \"recommended_workloads\": [\"batch-processing\", \"testing\"],
                \"timestamp\": \"$(date -Iseconds)\"
            }"
        fi
        
        sleep 3600  # Check every hour
    done
}

get_onprem_usage() {
    # Calculate on-premises resource utilization
    echo "55"  # Example: 55% utilization
}

get_cloud_usage() {
    # Calculate cloud resource utilization
    echo "85"  # Example: 85% utilization
}

optimize_costs
```

---

## Use Case 8: Disaster Recovery

### Scenario
Implement automated disaster recovery with real-time replication and failover coordination across geographically distributed sites.

### Implementation

#### Primary Site Setup
```bash
# primary_site.sh
#!/bin/bash

SITE_NAME="primary_datacenter"
SITE_LOCATION="us_east_1"

# Start primary site P2P node
astro p2p start \
    --node-name "dr-primary-${SITE_LOCATION}" \
    --host-ip "203.0.113.10" \
    --port 9001

# Start disaster recovery monitoring
nohup ./dr_monitor.sh "$SITE_NAME" "primary" > /dev/null 2>&1 &

# Start data replication service
nohup ./data_replication.sh "$SITE_NAME" > /dev/null 2>&1 &

# Publish primary site status
astro p2p publish --topic disaster-recovery --message "{
    \"site\": \"${SITE_NAME}\",
    \"role\": \"primary\",
    \"location\": \"${SITE_LOCATION}\",
    \"status\": \"active\",
    \"services\": {
        \"database\": \"active\",
        \"application_servers\": \"active\",
        \"load_balancer\": \"active\",
        \"storage\": \"active\"
    },
    \"replication\": {
        \"targets\": [\"secondary_datacenter\", \"dr_datacenter\"],
        \"lag_seconds\": 0
    },
    \"timestamp\": \"$(date -Iseconds)\"
}"
```

#### Secondary Site Setup
```bash
# secondary_site.sh
#!/bin/bash

SITE_NAME="secondary_datacenter"
SITE_LOCATION="us_west_1"
PRIMARY_PEER="/ip4/203.0.113.10/tcp/9001/p2p/PRIMARY_PEER_ID"

# Start secondary site P2P node
astro p2p start \
    --node-name "dr-secondary-${SITE_LOCATION}" \
    --host-ip "198.51.100.20" \
    --port 9001 \
    --bootstrap "$PRIMARY_PEER"

# Start standby monitoring
nohup ./dr_monitor.sh "$SITE_NAME" "secondary" > /dev/null 2>&1 &

# Start replication receiver
nohup ./replication_receiver.sh "$SITE_NAME" > /dev/null 2>&1 &

# Publish secondary site status
astro p2p publish --topic disaster-recovery --message "{
    \"site\": \"${SITE_NAME}\",
    \"role\": \"secondary\",
    \"location\": \"${SITE_LOCATION}\",
    \"status\": \"standby\",
    \"readiness\": {
        \"database_replica\": \"synchronized\",
        \"application_images\": \"ready\",
        \"configuration\": \"synchronized\",
        \"network\": \"ready\"
    },
    \"failover_time_estimate\": \"120_seconds\",
    \"timestamp\": \"$(date -Iseconds)\"
}"
```

#### Disaster Recovery Monitor
```bash
# dr_monitor.sh
#!/bin/bash

SITE_NAME="$1"
SITE_ROLE="$2"

monitor_primary_health() {
    while true; do
        if [ "$SITE_ROLE" = "secondary" ]; then
            # Check if primary site is responding
            PRIMARY_LAST_SEEN=$(check_primary_connectivity)
            
            if [ "$PRIMARY_LAST_SEEN" -gt 300 ]; then  # 5 minutes
                echo "🚨 Primary site appears down, initiating failover..."
                initiate_failover
            fi
        fi
        
        # Publish health status
        astro p2p publish --topic dr-health --message "{
            \"site\": \"${SITE_NAME}\",
            \"role\": \"${SITE_ROLE}\",
            \"health_check\": {
                \"database\": \"$(check_database_health)\",
                \"application\": \"$(check_application_health)\",
                \"network\": \"$(check_network_health)\",
                \"storage\": \"$(check_storage_health)\"
            },
            \"timestamp\": \"$(date -Iseconds)\"
        }"
        
        sleep 30
    done
}

initiate_failover() {
    echo "🔄 Starting disaster recovery failover process..."
    
    # Announce failover intention
    astro p2p publish --topic disaster-recovery --message "{
        \"action\": \"failover_initiated\",
        \"from_site\": \"primary_datacenter\",
        \"to_site\": \"${SITE_NAME}\",
        \"reason\": \"primary_site_unavailable\",
        \"estimated_completion\": \"$(date -d '+2 minutes' -Iseconds)\",
        \"timestamp\": \"$(date -Iseconds)\"
    }"
    
    # Execute failover steps
    promote_database_replica
    start_application_services
    update_dns_records
    configure_load_balancer
    
    # Announce failover completion
    astro p2p publish --topic disaster-recovery --message "{
        \"action\": \"failover_completed\",
        \"new_primary_site\": \"${SITE_NAME}\",
        \"services_status\": \"active\",
        \"failover_duration\": \"$(calculate_failover_time)\",
        \"timestamp\": \"$(date -Iseconds)\"
    }"
    
    echo "✅ Disaster recovery failover completed successfully"
}

promote_database_replica() {
    echo "📊 Promoting database replica to primary..."
    # Implementation would promote read replica to master
    docker exec postgres-replica pg_promote
}

start_application_services() {
    echo "🚀 Starting application services..."
    # Start all application containers
    docker-compose -f /etc/dr/application-stack.yml up -d
}

update_dns_records() {
    echo "🌐 Updating DNS records..."
    # Update DNS to point to secondary site
    # This would integrate with DNS provider API
}

configure_load_balancer() {
    echo "⚖️ Configuring load balancer..."
    # Update load balancer configuration
    nginx -s reload
}

check_primary_connectivity() {
    # Return seconds since last successful connection to primary
    echo "180"  # Example: 3 minutes
}

check_database_health() {
    docker exec postgres pg_isready >/dev/null 2>&1 && echo "healthy" || echo "unhealthy"
}

check_application_health() {
    curl -s http://localhost:8080/health >/dev/null 2>&1 && echo "healthy" || echo "unhealthy"
}

check_network_health() {
    ping -c 1 8.8.8.8 >/dev/null 2>&1 && echo "healthy" || echo "unhealthy"
}

check_storage_health() {
    df / | tail -1 | awk '{if ($5+0 < 90) print "healthy"; else print "unhealthy"}'
}

monitor_primary_health
```

#### Data Replication Service
```bash
# data_replication.sh
#!/bin/bash

SITE_NAME="$1"

replicate_data() {
    while true; do
        # Database replication (streaming replication)
        replicate_database
        
        # File system replication
        replicate_files
        
        # Configuration replication
        replicate_configuration
        
        # Report replication status
        astro p2p publish --topic data-replication --message "{
            \"source_site\": \"${SITE_NAME}\",
            \"replication_status\": {
                \"database\": {
                    \"lag_seconds\": $(get_db_replication_lag),
                    \"last_sync\": \"$(date -Iseconds)\"
                },
                \"files\": {
                    \"bytes_transferred\": $(get_file_sync_bytes),
                    \"last_sync\": \"$(date -Iseconds)\"
                },
                \"configuration\": {
                    \"last_sync\": \"$(date -Iseconds)\"
                }
            },
            \"timestamp\": \"$(date -Iseconds)\"
        }"
        
        sleep 60
    done
}

replicate_database() {
    # PostgreSQL streaming replication status check
    DB_LAG=$(psql -t -c "SELECT EXTRACT(EPOCH FROM (now() - pg_last_xact_replay_timestamp()))" 2>/dev/null || echo "0")
    
    if [ "${DB_LAG%.*}" -gt 60 ]; then
        echo "⚠️ Database replication lag: ${DB_LAG} seconds"
        # Alert on high replication lag
        astro p2p publish --topic alerts --message "{
            \"alert_type\": \"replication_lag\",
            \"severity\": \"warning\",
            \"database_lag_seconds\": ${DB_LAG},
            \"site\": \"${SITE_NAME}\",
            \"timestamp\": \"$(date -Iseconds)\"
        }"
    fi
}

replicate_files() {
    # Rsync file replication to secondary sites
    rsync -avz --delete /data/ dr-secondary:/data/ >/dev/null 2>&1
    rsync -avz --delete /config/ dr-secondary:/config/ >/dev/null 2>&1
}

replicate_configuration() {
    # Sync Docker Compose files and configs
    rsync -avz /etc/docker/compose/ dr-secondary:/etc/docker/compose/ >/dev/null 2>&1
}

get_db_replication_lag() {
    psql -t -c "SELECT EXTRACT(EPOCH FROM (now() - pg_last_xact_replay_timestamp()))" 2>/dev/null || echo "0"
}

get_file_sync_bytes() {
    # Get bytes transferred in last sync
    tail -1 /var/log/rsync.log | grep -o '[0-9,]* bytes' | sed 's/,//g' | awk '{print $1}' || echo "0"
}

replicate_data
```

---

## Summary

These use cases demonstrate the versatility and power of the Astro P2P networking system:

### Key Benefits Demonstrated

1. **Decentralization**: No single point of failure across all scenarios
2. **Scalability**: Easy addition of new nodes and services
3. **Resilience**: Automatic failover and recovery capabilities
4. **Real-time Communication**: Instant status updates and coordination
5. **Flexibility**: Adaptable to various deployment patterns
6. **Cost Optimization**: Intelligent resource allocation and usage
7. **Developer Productivity**: Enhanced collaboration and resource sharing
8. **Operational Efficiency**: Automated monitoring and management

### Implementation Patterns

- **Service Discovery**: Automatic discovery and registration of services
- **Health Monitoring**: Continuous monitoring with automated alerting
- **Resource Coordination**: Intelligent workload distribution
- **Configuration Management**: Centralized configuration with distributed deployment
- **Data Replication**: Real-time data synchronization across sites
- **Failover Automation**: Automatic disaster recovery and failover

These examples provide a foundation for implementing P2P networking in various real-world scenarios, demonstrating both the technical capabilities and practical applications of the Astro P2P system.
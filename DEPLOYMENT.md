# Production Suricata AF_PACKET & Linux Sensor Deployment Guide

This guide details how to deploy **Suricata as the primary high-throughput packet inspection sensor** on Linux using `AF_PACKET` kernel fanout alongside NetSentry.

---

## 1. Why Suricata Runs on the Host (Not Standard Docker Bridge)

Standard Docker container network drivers (`bridge`) isolate network namespaces and only receive packets destined for the container itself. 

To monitor an entire physical or virtual network:
- **Suricata must run on the host** (or inside a container with `network_mode: host` and `cap_add: [NET_ADMIN, NET_RAW]`).
- It binds directly to the physical monitoring adapter (e.g. `eth0` or a mirrored SPAN port `eth1`) using the Linux kernel **`AF_PACKET`** high-speed capture driver.

---

## 2. Linux Host Setup & Suricata Installation

### On Ubuntu 22.04 / 24.04 LTS or Debian 12:

```bash
# 1. Add official OISF Suricata stable repository
sudo add-apt-repository ppa:oisf/suricata-stable -y
sudo apt-get update

# 2. Install Suricata and jq
sudo apt-get install suricata jq -y

# 3. Update Emerging Threats Open signatures
sudo suricata-update
```

---

## 3. Configuring Suricata with AF_PACKET & EVE JSON

Edit `/etc/suricata/suricata.yaml`:

### A. Network Interface Configuration (`af-packet`)
Replace `eth0` with your dedicated sniffing interface (e.g., SPAN mirror port):
```yaml
af-packet:
  - interface: eth0
    threads: auto
    cluster-id: 99
    cluster-type: cluster_flow
    defrag: yes
    use-mmap: yes
    mmap-locked: yes
    tpacket-v3: yes
    ring-size: 2048
    block-size: 32768
```

### B. Enable EVE JSON Output
Ensure the `eve-log` section writes to `/var/log/suricata/eve.json`:
```yaml
outputs:
  - eve-log:
      enabled: yes
      filetype: regular
      filename: eve.json
      types:
        - alert:
            payload: no             # Preserve privacy / save disk
            payload-buffer-size: 4kb
            packet: no
            metadata: yes
            tagged-packets: yes
        - anomaly:
            enabled: yes
            types:
              decode: yes
              stream: yes
              applayer: yes
        - dns:
            query: yes
            answer: yes
        - flow
```

---

## 4. Run Suricata Sensor Service

```bash
# Verify configuration syntax
sudo suricata -T -c /etc/suricata/suricata.yaml -v

# Enable and start the systemd service
sudo systemctl enable suricata
sudo systemctl restart suricata

# Verify live EVE output stream
sudo tail -f /var/log/suricata/eve.json | jq .
```

---

## 5. Starting the NetSentry Backend & SOC Stack

The NetSentry Docker Compose configuration mounts `/var/log/suricata` in read-only mode so the FastAPI ingestor streams live Suricata alerts:

```bash
cd NIDS
docker-compose up -d --build
```

Check the NetSentry sensor connection:
```bash
curl http://localhost:8000/api/threat-intel/suricata/status | jq .
```
Expected output:
```json
{
  "installed": true,
  "eve_json_path": "/var/log/suricata/eve.json",
  "eve_exists": true
}
```

---

## 6. Safety & Active Defense Policy

In accordance with strict production cybersecurity guidelines:
1. **Passive Sniffing Only**: Suricata runs in IDS mode (`AF_PACKET`). Inline IPS mode (`NFQueue`) is disabled by default.
2. **No Auto-Drops**: Neither Suricata nor NetSentry will automatically execute host firewall drop rules.
3. **Manual Operator Mitigation**: All IP blocks must be administrator-reviewed through the SOC dashboard.

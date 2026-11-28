# NetSentry: Intelligent Network Intrusion Detection & Monitoring System

NetSentry is a modular, high-performance Network Intrusion Detection System (NIDS) and real-time Security Operations Center (SOC) dashboard. It inspects network packet flows, executes heuristic threat detection rules, generates forensic alerts with deduplication, and provides offline PCAP forensic analysis.

---

## Architecture Overview

```
                      Network Interfaces (Npcap / TShark / Scapy)
                                          |
                                          v
                              Packet Capture Engine
                                          |
                                          v
                                Packet Metadata Layer
                                          |
                                          v
                             Threat Detection Engine
                   +----------------------+----------------------+
                   |                      |                      |
                   v                      v                      v
             Port Scan Rule         SYN Flood Rule        DNS Anomaly Rule
                   |                      |                      |
                   +----------------------+----------------------+
                                          |
                                          v
                                    Alert Manager
                                (Deduplication / DB)
                                          |
                                          v
                                   FastAPI Backend
                               +----------+----------+
                               |                     |
                               v                     v
                           PostgreSQL            WebSocket
                           (or SQLite)               |
                                                     v
                                              React Dashboard
```

---

## Key Features

1. **Live Network Capture Engine**:
   - Interface enumeration and selection (Windows Npcap support).
   - Real-time packet parsing (TCP, UDP, ICMP, DNS metadata) without full payload storage for privacy.
   - Flow aggregation and direction classification (INBOUND, OUTBOUND, LOCAL).

2. **Modular Rule-Based Detection Engine**:
   - **Port Scan Detection**: Sliding time window tracking connection attempts across unique destination ports.
   - **Suspicious IP Identification**: Blocklist matching and excessive connection request detection.
   - **Traffic Anomaly Detection**: Sudden global and per-host packet frequency spikes (PPS).
   - **SYN Flood Detection**: Monitored TCP SYN vs SYN-ACK anomalies and incomplete handshake bursts.
   - **DNS Anomaly Detection**: Unusually long domain names (DNS tunneling / DGA indicators) and query rate spikes.

3. **Alert Management**:
   - Deduplication engine suppressing repetitive alerts within configurable time windows.
   - Severity classification: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `INFO`.
   - Alert lifecycle status workflow (`NEW`, `ACKNOWLEDGED`, `RESOLVED`).

4. **SOC Frontend Dashboard**:
   - **Overview Dashboard**: Traffic velocity, protocol distribution, active flows, threat counters, and bandwidth charts.
   - **Live Network Monitoring**: Real-time streaming table with protocol/IP filters and pause/resume.
   - **Threat Detection**: Forensic alert viewer with raw evidence inspection and status updates.
   - **IP Investigation**: Host-centric investigation profiling traffic volume, protocols, and past alerts.
   - **Offline PCAP Analysis**: Drag-and-drop `.pcap` or `.pcapng` upload executing full detection heuristics.
   - **Settings**: Interface selector and threshold configurations.

---

## Windows Prerequisites & Setup

### 1. Npcap Installation (For Live Packet Sniffing on Windows)
Live packet capture requires the Npcap driver:
1. Download Npcap from [https://npcap.com/#download](https://npcap.com/#download).
2. During installation, ensure **"Install Npcap in WinPcap API-compatible Mode"** is checked.
> *Note: Offline PCAP analysis functions completely without Npcap or elevated privileges.*

---

## Quick Start Guide

### 1. Backend Setup
```powershell
# Set Python path to backend
$env:PYTHONPATH = "backend"

# Install Python dependencies
pip install -r backend/requirements.txt

# Run backend test suite
python -m pytest backend/tests -v

# Start FastAPI server
python -m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload
```

### 2. Frontend Setup
```powershell
cd frontend
npm install
npm run dev
```
Open your browser at `http://localhost:5173`.

### 3. All-in-One PowerShell Launcher
```powershell
.\start-netsentry.ps1
```

---

## Database Configuration

NetSentry works out of the box with zero configuration using SQLite (`sqlite:///./netsentry.db`).

To use **PostgreSQL**:
1. Start the PostgreSQL Docker container:
   ```bash
   docker-compose up -d
   ```
2. Update `.env` or set environment variable:
   ```env
   DATABASE_URL=postgresql://netsentry_user:netsentry_password@localhost:5432/netsentry
   ```

---

## Testing & PCAP Verification

To generate simulated attack datasets and test offline analysis:
```powershell
$env:PYTHONPATH = "backend"
python test_data/generate_pcaps.py
```
This generates:
- `test_data/normal_traffic.pcap`: Baseline web traffic.
- `test_data/port_scan.pcap`: Rapid port scanning activity across 25 ports.
- `test_data/syn_flood.pcap`: TCP SYN packet bursts.
- `test_data/dns_tunnel.pcap`: Exfiltration DNS queries with excessively long domains.

You can upload any of these files directly into the **PCAP Analysis** tab in the dashboard.

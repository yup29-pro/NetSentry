import axios from 'axios';
import { 
  SystemStats, 
  NetworkInterface, 
  NetworkPacket, 
  NetworkFlow, 
  SecurityAlert, 
  ProtocolStat, 
  TrafficHistoryPoint,
  IPInvestigation
} from '../types';

const API_BASE = 'http://localhost:8000/api';

export const api = {
  // Health
  getHealth: async () => {
    const res = await axios.get(`${API_BASE}/health`);
    return res.data;
  },

  // Interfaces & Capture
  getInterfaces: async (): Promise<NetworkInterface[]> => {
    const res = await axios.get(`${API_BASE}/interfaces`);
    return res.data;
  },
  startCapture: async (interface_name?: string) => {
    const res = await axios.post(`${API_BASE}/capture/start`, { interface_name });
    return res.data;
  },
  stopCapture: async () => {
    const res = await axios.post(`${API_BASE}/capture/stop`);
    return res.data;
  },
  getCaptureStatus: async () => {
    const res = await axios.get(`${API_BASE}/capture/status`);
    return res.data;
  },

  // Packets & Flows
  getPackets: async (params?: { limit?: number; protocol?: string; ip?: string; direction?: string }): Promise<NetworkPacket[]> => {
    const res = await axios.get(`${API_BASE}/packets`, { params });
    return res.data;
  },
  getFlows: async (limit = 50): Promise<NetworkFlow[]> => {
    const res = await axios.get(`${API_BASE}/flows`, { params: { limit } });
    return res.data;
  },

  // Alerts
  getAlerts: async (params?: { limit?: number; severity?: string; category?: string; status?: string }): Promise<SecurityAlert[]> => {
    const res = await axios.get(`${API_BASE}/alerts`, { params });
    return res.data;
  },
  getAlertById: async (id: number): Promise<SecurityAlert> => {
    const res = await axios.get(`${API_BASE}/alerts/${id}`);
    return res.data;
  },
  updateAlertStatus: async (id: number, status: string) => {
    const res = await axios.patch(`${API_BASE}/alerts/${id}/status`, { status });
    return res.data;
  },

  // Statistics
  getOverviewStats: async (): Promise<SystemStats> => {
    const res = await axios.get(`${API_BASE}/statistics/overview`);
    return res.data;
  },
  getProtocols: async (): Promise<ProtocolStat[]> => {
    const res = await axios.get(`${API_BASE}/statistics/protocols`);
    return res.data;
  },
  getTrafficHistory: async (): Promise<TrafficHistoryPoint[]> => {
    const res = await axios.get(`${API_BASE}/statistics/traffic`);
    return res.data;
  },

  // IP Investigation
  investigateIp: async (ip: string): Promise<IPInvestigation> => {
    const res = await axios.get(`${API_BASE}/investigation/ip/${encodeURIComponent(ip)}`);
    return res.data;
  },

  // PCAP upload
  analyzePcap: async (file: File) => {
    const formData = new FormData();
    formData.append('file', file);
    const res = await axios.post(`${API_BASE}/analysis/pcap`, formData, {
      headers: { 'Content-Type': 'multipart/form-data' }
    });
    return res.data;
  }
};

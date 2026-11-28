export interface NetworkPacket {
  id?: number;
  timestamp: string;
  source_ip: string;
  destination_ip: string;
  source_port?: number;
  destination_port?: number;
  protocol: string;
  packet_size: number;
  tcp_flags?: string;
  direction: 'INBOUND' | 'OUTBOUND' | 'LOCAL';
}

export interface NetworkFlow {
  id?: number;
  source_ip: string;
  destination_ip: string;
  source_port?: number;
  destination_port?: number;
  protocol: string;
  first_seen: string;
  last_seen: string;
  packet_count: number;
  total_bytes: number;
  connection_status: string;
}

export interface SecurityAlert {
  id: number;
  timestamp: string;
  source_ip: string;
  destination_ip?: string;
  category: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO';
  description: string;
  detection_rule?: string;
  evidence?: Record<string, any>;
  status: 'NEW' | 'ACKNOWLEDGED' | 'RESOLVED';
}

export interface SystemStats {
  total_packets: number;
  incoming_packets: number;
  outgoing_packets: number;
  active_flows: number;
  total_alerts: number;
  critical_alerts: number;
  high_alerts: number;
  capture_status: 'RUNNING' | 'STOPPED';
  active_interface?: string;
  packets_per_second: number;
  bytes_per_second: number;
}

export interface NetworkInterface {
  name: string;
  description?: string;
  ip_address?: string;
  mac_address?: string;
  is_active: boolean;
}

export interface TrafficHistoryPoint {
  timestamp: string;
  incoming_bytes: number;
  outgoing_bytes: number;
  packet_count: number;
}

export interface ProtocolStat {
  protocol: string;
  count: number;
  percentage: number;
}

export interface IPInvestigation {
  ip: string;
  is_private: boolean;
  is_local: boolean;
  is_blocklisted: boolean;
  total_connections: number;
  total_bytes: number;
  first_seen?: string;
  last_seen?: string;
  protocol_usage: Record<string, number>;
  alerts_associated: SecurityAlert[];
  recent_flows: NetworkFlow[];
}

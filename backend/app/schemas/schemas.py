from pydantic import BaseModel
from typing import Optional, Dict, Any, List
from datetime import datetime

class PacketBase(BaseModel):
    timestamp: datetime
    source_ip: str
    destination_ip: str
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: str
    packet_size: int
    tcp_flags: Optional[str] = None
    direction: str = "INBOUND"

class PacketResponse(PacketBase):
    id: int

    class Config:
        from_attributes = True

class FlowBase(BaseModel):
    source_ip: str
    destination_ip: str
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: str
    first_seen: datetime
    last_seen: datetime
    packet_count: int
    total_bytes: int
    connection_status: str

class FlowResponse(FlowBase):
    id: int

    class Config:
        from_attributes = True

class AlertBase(BaseModel):
    timestamp: datetime
    source_ip: str
    destination_ip: Optional[str] = None
    category: str
    severity: str
    description: str
    detection_rule: Optional[str] = None
    evidence: Optional[Dict[str, Any]] = None
    status: str = "NEW"

class AlertCreate(AlertBase):
    pass

class AlertResponse(AlertBase):
    id: int

    class Config:
        from_attributes = True

class AlertStatusUpdate(BaseModel):
    status: str  # NEW, ACKNOWLEDGED, RESOLVED

class InterfaceInfo(BaseModel):
    id: Optional[int] = None
    name: str
    description: Optional[str] = None
    ip_address: Optional[str] = None
    mac_address: Optional[str] = None
    is_active: bool = False

class CaptureStartRequest(BaseModel):
    interface_name: Optional[str] = None
    promiscuous: bool = True
    packet_filter: Optional[str] = None

class SystemOverviewStats(BaseModel):
    total_packets: int
    incoming_packets: int
    outgoing_packets: int
    active_flows: int
    total_alerts: int
    critical_alerts: int
    high_alerts: int
    capture_status: str
    active_interface: Optional[str] = None
    packets_per_second: float = 0.0
    bytes_per_second: float = 0.0

class ProtocolDistribution(BaseModel):
    protocol: str
    count: int
    percentage: float

class TrafficDataPoint(BaseModel):
    timestamp: str
    incoming_bytes: int
    outgoing_bytes: int
    packet_count: int

class IPInvestigationResult(BaseModel):
    ip: str
    is_private: bool
    is_local: bool
    is_blocklisted: bool
    total_connections: int
    total_bytes: int
    first_seen: Optional[datetime]
    last_seen: Optional[datetime]
    protocol_usage: Dict[str, int]
    alerts_associated: List[AlertResponse]
    recent_flows: List[FlowResponse]

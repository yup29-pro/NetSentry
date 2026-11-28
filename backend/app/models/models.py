from sqlalchemy import Column, Integer, BigInteger, String, Float, DateTime, Text, JSON, Boolean, Index
from datetime import datetime
from app.database import Base

class NetworkPacket(Base):
    __tablename__ = "network_packets"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    source_ip = Column(String(45), index=True)
    destination_ip = Column(String(45), index=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(10), index=True)
    packet_size = Column(Integer)
    tcp_flags = Column(String(20), nullable=True)
    direction = Column(String(10), default="INBOUND")

    __table_args__ = (
        Index("idx_packets_timestamp_ip", "timestamp", "source_ip", "destination_ip"),
    )

class NetworkFlow(Base):
    __tablename__ = "network_flows"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    source_ip = Column(String(45), index=True)
    destination_ip = Column(String(45), index=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(10), index=True)
    first_seen = Column(DateTime, default=datetime.utcnow, index=True)
    last_seen = Column(DateTime, default=datetime.utcnow, index=True)
    packet_count = Column(Integer, default=1)
    total_bytes = Column(BigInteger, default=0)
    connection_status = Column(String(20), default="ACTIVE")

    __table_args__ = (
        Index("idx_flows_lookup", "source_ip", "destination_ip", "protocol", "destination_port"),
    )

class SecurityAlert(Base):
    __tablename__ = "security_alerts"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    source = Column(String(30), default="BEHAVIORAL", index=True)  # SURICATA, BEHAVIORAL, THREAT_INTEL
    source_ip = Column(String(45), index=True)
    destination_ip = Column(String(45), nullable=True, index=True)
    category = Column(String(100), index=True)
    severity = Column(String(20), index=True)  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    description = Column(Text)
    detection_rule = Column(String(100), nullable=True)
    evidence = Column(JSON, nullable=True)
    threat_intel_context = Column(JSON, nullable=True)
    status = Column(String(20), default="NEW", index=True)  # NEW, ACKNOWLEDGED, RESOLVED

class NetworkInterfaceModel(Base):
    __tablename__ = "network_interfaces"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    interface_name = Column(String(100), unique=True)
    interface_description = Column(String(255), nullable=True)
    ip_address = Column(String(45), nullable=True)
    mac_address = Column(String(20), nullable=True)
    is_active = Column(Boolean, default=False)

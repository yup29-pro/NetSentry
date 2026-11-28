from pydantic_settings import BaseSettings
from typing import List
import os

class Settings(BaseSettings):
    APP_NAME: str = "NetSentry NIDS"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = True
    
    # Database: Supports SQLite (default for instant zero-dependency local run) & PostgreSQL
    DATABASE_URL: str = os.getenv("DATABASE_URL", "sqlite:///./netsentry.db")
    
    # Packet capture
    DEFAULT_INTERFACE: str = ""
    PACKET_BUFFER_SIZE: int = 1000
    RETENTION_MAX_PACKETS: int = 50000
    RETENTION_MAX_FLOWS: int = 20000
    
    # Detection Thresholds
    PORT_SCAN_PORT_THRESHOLD: int = 15       # unique ports in window
    PORT_SCAN_WINDOW_SECONDS: int = 10      # sliding window in seconds
    
    TRAFFIC_SPIKE_PPS_THRESHOLD: int = 250  # packets per second from an IP or total
    TRAFFIC_WINDOW_SECONDS: int = 5
    
    SYN_FLOOD_THRESHOLD: int = 50           # SYN packets in window
    SYN_FLOOD_WINDOW_SECONDS: int = 5
    
    DNS_QUERY_BURST_THRESHOLD: int = 30     # queries in window
    DNS_WINDOW_SECONDS: int = 5
    DNS_LONG_DOMAIN_LENGTH: int = 50        # suspicious domain length (e.g. DNS tunneling / DGA)
    
    # Blocklist
    IP_BLOCKLIST: List[str] = [
        "198.51.100.4",
        "203.0.113.195",
        "185.220.101.5"
    ]
    
    # Deduplication
    ALERT_DEDUP_WINDOW_SECONDS: int = 30
    
    class Config:
        env_file = ".env"
        extra = "allow"

settings = Settings()

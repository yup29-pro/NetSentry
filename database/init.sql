-- NetSentry PostgreSQL Schema Initialization

CREATE TABLE IF NOT EXISTS network_packets (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMP WITHOUT TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC'),
    source_ip VARCHAR(45) NOT NULL,
    destination_ip VARCHAR(45) NOT NULL,
    source_port INTEGER,
    destination_port INTEGER,
    protocol VARCHAR(10) NOT NULL,
    packet_size INTEGER NOT NULL,
    tcp_flags VARCHAR(20),
    direction VARCHAR(10) DEFAULT 'INBOUND'
);

CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON network_packets (timestamp);
CREATE INDEX IF NOT EXISTS idx_packets_source_ip ON network_packets (source_ip);
CREATE INDEX IF NOT EXISTS idx_packets_destination_ip ON network_packets (destination_ip);
CREATE INDEX IF NOT EXISTS idx_packets_protocol ON network_packets (protocol);

CREATE TABLE IF NOT EXISTS network_flows (
    id SERIAL PRIMARY KEY,
    source_ip VARCHAR(45) NOT NULL,
    destination_ip VARCHAR(45) NOT NULL,
    source_port INTEGER,
    destination_port INTEGER,
    protocol VARCHAR(10) NOT NULL,
    first_seen TIMESTAMP WITHOUT TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC'),
    last_seen TIMESTAMP WITHOUT TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC'),
    packet_count INTEGER DEFAULT 1,
    total_bytes BIGINT DEFAULT 0,
    connection_status VARCHAR(20) DEFAULT 'ACTIVE'
);

CREATE INDEX IF NOT EXISTS idx_flows_lookup ON network_flows (source_ip, destination_ip, protocol, destination_port);
CREATE INDEX IF NOT EXISTS idx_flows_last_seen ON network_flows (last_seen);

CREATE TABLE IF NOT EXISTS security_alerts (
    id SERIAL PRIMARY KEY,
    timestamp TIMESTAMP WITHOUT TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC'),
    source_ip VARCHAR(45) NOT NULL,
    destination_ip VARCHAR(45),
    category VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    description TEXT NOT NULL,
    detection_rule VARCHAR(100),
    evidence JSONB,
    status VARCHAR(20) DEFAULT 'NEW'
);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON security_alerts (timestamp);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON security_alerts (severity);
CREATE INDEX IF NOT EXISTS idx_alerts_category ON security_alerts (category);
CREATE INDEX IF NOT EXISTS idx_alerts_status ON security_alerts (status);

CREATE TABLE IF NOT EXISTS network_interfaces (
    id SERIAL PRIMARY KEY,
    interface_name VARCHAR(100) UNIQUE NOT NULL,
    interface_description VARCHAR(255),
    ip_address VARCHAR(45),
    mac_address VARCHAR(20),
    is_active BOOLEAN DEFAULT FALSE
);

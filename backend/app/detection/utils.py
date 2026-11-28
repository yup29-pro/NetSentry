import ipaddress
import socket
from typing import List, Dict, Any
from app.config import settings

def is_ip_private(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False

def is_ip_local(ip_str: str, local_ips: List[str]) -> bool:
    if ip_str in local_ips:
        return True
    try:
        ip = ipaddress.ip_address(ip_str)
        return ip.is_loopback
    except ValueError:
        return False

def classify_direction(src_ip: str, dst_ip: str, local_ips: List[str]) -> str:
    src_is_local = is_ip_local(src_ip, local_ips)
    dst_is_local = is_ip_local(dst_ip, local_ips)

    if src_is_local and dst_is_local:
        return "LOCAL"
    elif src_is_local and not dst_is_local:
        return "OUTBOUND"
    else:
        return "INBOUND"

def get_system_local_ips() -> List[str]:
    local_ips = {"127.0.0.1", "::1"}
    try:
        hostname = socket.gethostname()
        for ip in socket.gethostbyname_ex(hostname)[2]:
            local_ips.add(ip)
    except Exception:
        pass
    return list(local_ips)

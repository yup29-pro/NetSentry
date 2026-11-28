import socket
from typing import List, Dict, Any
from app.models.models import NetworkInterfaceModel
from app.database import SessionLocal

def list_system_interfaces() -> List[Dict[str, Any]]:
    """
    Enumerates available network interfaces using Scapy and standard socket tools,
    handling Windows Npcap requirements gracefully.
    """
    results = []
    seen_names = set()

    # Try scapy if available
    try:
        from scapy.all import get_if_list, conf
        if_list = conf.ifaces
        for name, iface in if_list.items():
            iface_name = getattr(iface, "name", str(name))
            desc = getattr(iface, "description", getattr(iface, "network_name", iface_name))
            ip = getattr(iface, "ip", None)
            mac = getattr(iface, "mac", None)
            
            if iface_name not in seen_names:
                seen_names.add(iface_name)
                results.append({
                    "name": iface_name,
                    "description": desc or iface_name,
                    "ip_address": ip or "0.0.0.0",
                    "mac_address": mac or "00:00:00:00:00:00",
                    "is_active": True if (ip and ip != "0.0.0.0" and not ip.startswith("169.254")) else False
                })
    except Exception:
        pass

    # Fallback / augment with standard hostname lookup
    if not results:
        try:
            hostname = socket.gethostname()
            host_ips = socket.gethostbyname_ex(hostname)[2]
            for idx, ip in enumerate(host_ips):
                results.append({
                    "name": f"Interface-{idx}",
                    "description": f"Host Adapter ({ip})",
                    "ip_address": ip,
                    "mac_address": "N/A",
                    "is_active": True
                })
        except Exception:
            results.append({
                "name": "Default",
                "description": "Standard Loopback / Default Interface",
                "ip_address": "127.0.0.1",
                "mac_address": "00:00:00:00:00:00",
                "is_active": True
            })

    return results

def sync_interfaces_to_db():
    """Sync enumerated network interfaces into database NetworkInterfaces table."""
    interfaces = list_system_interfaces()
    db = SessionLocal()
    try:
        for iface in interfaces:
            existing = db.query(NetworkInterfaceModel).filter(NetworkInterfaceModel.interface_name == iface["name"]).first()
            if not existing:
                new_row = NetworkInterfaceModel(
                    interface_name=iface["name"],
                    interface_description=iface.get("description"),
                    ip_address=iface.get("ip_address"),
                    mac_address=iface.get("mac_address"),
                    is_active=iface.get("is_active", False)
                )
                db.add(new_row)
            else:
                existing.ip_address = iface.get("ip_address")
                existing.interface_description = iface.get("description")
                existing.is_active = iface.get("is_active", False)
        db.commit()
    except Exception:
        db.rollback()
    finally:
        db.close()

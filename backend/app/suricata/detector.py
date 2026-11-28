import shutil
import subprocess
import os
from typing import Dict, Any, Optional

class SuricataDetector:
    """
    Detects Suricata binary, checks version, locates config and eve.json paths.
    """
    DEFAULT_CONFIG_PATHS = [
        "/etc/suricata/suricata.yaml",
        "/usr/local/etc/suricata/suricata.yaml",
        "C:\\Program Files\\Suricata\\suricata.yaml",
        "C:\\Suricata\\suricata.yaml",
    ]

    DEFAULT_EVE_PATHS = [
        "/var/log/suricata/eve.json",
        "/usr/local/var/log/suricata/eve.json",
        "C:\\Program Files\\Suricata\\log\\eve.json",
        "C:\\Suricata\\log\\eve.json",
        "./eve.json",
    ]

    @staticmethod
    def find_suricata_binary() -> Optional[str]:
        # Check standard PATH
        binary = shutil.which("suricata")
        if binary:
            return binary
        # Check standard Windows paths
        win_paths = [
            "C:\\Program Files\\Suricata\\suricata.exe",
            "C:\\Suricata\\suricata.exe"
        ]
        for p in win_paths:
            if os.path.isfile(p):
                return p
        return None

    @classmethod
    def get_suricata_status(cls, custom_eve_path: Optional[str] = None) -> Dict[str, Any]:
        binary = cls.find_suricata_binary()
        is_installed = binary is not None
        version = None

        if is_installed and binary:
            try:
                res = subprocess.run([binary, "-V"], capture_output=True, text=True, timeout=3)
                version = res.stdout.strip() or res.stderr.strip()
            except Exception:
                version = "Unknown version"

        # Locate eve.json
        eve_path = None
        if custom_eve_path and os.path.exists(custom_eve_path):
            eve_path = custom_eve_path
        else:
            for p in cls.DEFAULT_EVE_PATHS:
                if os.path.exists(p):
                    eve_path = p
                    break

        # Locate config
        config_path = None
        for c in cls.DEFAULT_CONFIG_PATHS:
            if os.path.exists(c):
                config_path = c
                break

        return {
            "installed": is_installed,
            "binary_path": binary,
            "version": version,
            "eve_json_path": eve_path,
            "eve_exists": eve_path is not None and os.path.exists(eve_path),
            "config_path": config_path
        }

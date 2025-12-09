from typing import Dict, Tuple, Optional
import yaml

class DNSResolver:
    def __init__(self, config_path: str):
        with open(config_path) as f:
            self.records = yaml.safe_load(f) or {}

    def resolve(self, name: str, trace: list) -> Tuple[Optional[str], list]:
        """
        Resolve hostname to IPv4 address supporting A and CNAME.
        Returns (ip, trace). If NXDOMAIN, ip is None and trace updated.
        """
        seen = set()
        current = name
        while True:
            trace.append({"location": "DNS Resolver", "action": f"Lookup {current}"})
            if current in seen:
                trace.append({"location":"DNS Resolver","action":"CNAME loop detected"})
                return None, trace
            seen.add(current)
            record = self.records.get(current)
            if not record:
                trace.append({"location": "DNS Resolver", "action": f"NXDOMAIN for {current}"})
                return None, trace
            rtype = record.get("type", "").upper()
            if rtype == "A":
                ip = record.get("value")
                trace.append({"location": "DNS Resolver", "action": f"Resolved {name} -> {ip}"})
                return ip, trace
            elif rtype == "CNAME":
                alias = record.get("value")
                trace.append({"location": "DNS Resolver", "action": f"CNAME {current} -> {alias}"})
                current = alias
            else:
                trace.append({"location":"DNS Resolver","action":f"Unsupported record type {rtype}"})
                return None, trace

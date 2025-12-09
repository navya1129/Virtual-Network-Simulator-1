from typing import List, Dict, Any
import yaml
import ipaddress

class Firewall:
    def __init__(self, config_path: str):
        with open(config_path) as f:
            self.rules = yaml.safe_load(f) or []

    @staticmethod
    def _port_in_range(port: int, prange: str) -> bool:
        if prange is None:
            return True
        if isinstance(prange, int):
            return port == prange
        s = str(prange)
        if '-' in s:
            a,b = s.split('-',1)
            return int(a) <= port <= int(b)
        return int(s) == port

    def inspect(self, packet: Dict[str, Any], trace: List[Dict]) -> bool:
        """
        Process rules in order. Return True if packet allowed, False if denied.
        Append trace entries indicating which rule matched.
        """
        src_ip = ipaddress.ip_address(packet['src_ip'])
        proto = packet['protocol'].upper()
        dst_port = packet['dst_port']

        for idx, r in enumerate(self.rules, start=1):
            action = r.get("action","deny").lower()
            rule_proto = r.get("protocol","ANY").upper()
            src = r.get("src","0.0.0.0/0")
            dst_port_field = r.get("dst_port", None)

            try:
                src_net = ipaddress.ip_network(src, strict=False)
            except Exception:
                src_net = ipaddress.ip_network("0.0.0.0/0")

            proto_match = (rule_proto == "ANY") or (rule_proto == proto)
            src_match = src_ip in src_net
            port_match = self._port_in_range(dst_port, dst_port_field)

            if proto_match and src_match and port_match:
                trace.append({"location": "Firewall", "action": f"Rule #{idx} matched: {r} -> {action.upper()}"})
                return action == "allow"

        # default policy: allow (changeable if desired)
        trace.append({"location":"Firewall","action":"No rule matched -> DEFAULT ALLOW"})
        return True

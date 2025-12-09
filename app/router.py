from typing import List, Dict, Optional
import yaml
import ipaddress

class RouterEngine:
    def __init__(self, config_path: str):
        with open(config_path) as f:
            self.routes = yaml.safe_load(f) or []

        # pre-parse networks
        for r in self.routes:
            r['net'] = ipaddress.ip_network(r['dest_cidr'], strict=False)

    def longest_prefix_route(self, dst_ip: str) -> Optional[Dict]:
        ip = ipaddress.ip_address(dst_ip)
        best = None
        best_prefix = -1
        for r in self.routes:
            if ip in r['net']:
                plen = r['net'].prefixlen
                if plen > best_prefix:
                    best_prefix = plen
                    best = r
        return best

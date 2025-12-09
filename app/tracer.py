from .dns_resolver import DNSResolver
from .router import RouterEngine
from .firewall import Firewall
from typing import Dict, List, Any

class PacketTracer:
    def __init__(self, dns_conf, routes_conf, fw_conf):
        self.dns = DNSResolver(dns_conf)
        self.router = RouterEngine(routes_conf)
        self.firewall = Firewall(fw_conf)

    def trace_packet(self, packet: Dict[str, Any]) -> List[Dict[str,str]]:
        trace: List[Dict[str,str]] = []
        # 1) Resolve hostname if needed
        dst = packet.get("dst")
        dst_ip = None
        if not dst:
            trace.append({"location":"Orchestrator","action":"No destination provided"})
            return trace

        # if it looks like IP, use it directly
        import ipaddress
        try:
            ipaddress.ip_address(dst)
            dst_ip = dst
            trace.append({"location":"Orchestrator","action":f"Destination is IP {dst_ip}"})
        except Exception:
            # treat as hostname
            ip_resolved, trace = self.dns.resolve(dst, trace)
            if not ip_resolved:
                return trace
            dst_ip = ip_resolved

        # 2) Begin routing hops
        ttl = int(packet.get("ttl", 8))
        packet_state = {
            "src_ip": packet["src_ip"],
            "dst_ip": dst_ip,
            "dst_port": int(packet["dst_port"]),
            "protocol": packet["protocol"]
        }

        hop_count = 0
        max_hops = 30
        while True:
            if ttl <= 0:
                trace.append({"location":"Router","action":"Time to Live exceeded"})
                break
            if hop_count >= max_hops:
                trace.append({"location":"Router","action":"Max hops exceeded"})
                break

            route = self.router.longest_prefix_route(dst_ip)
            if route is None:
                trace.append({"location":"Router","action":"No route to host / Destination Unreachable"})
                break

            hop_count += 1
            ttl -= 1
            trace.append({"location": route.get("name", f"Router-{hop_count}"),
                          "action": f"Matched route {route['dest_cidr']} -> next_hop {route['next_hop']} via {route['iface']}. TTL now {ttl}"})

            # firewall check at this hop (simulate placed on this router)
            allowed = self.firewall.inspect(packet_state, trace)
            if not allowed:
                trace.append({"location": route.get("name",f"Router-{hop_count}"), "action": "Packet blocked by firewall"})
                break

            # if next_hop indicates DIRECT delivery
            nh = str(route.get("next_hop"))
            if nh.upper() in ("DIRECT","LOCAL","FINAL","0.0.0.0"):
                trace.append({"location":"Router","action":f"Delivered to {dst_ip} on interface {route['iface']}"})
                break

            # if next_hop equals destination IP, delivered
            if nh == dst_ip:
                trace.append({"location":"Router","action":f"Forwarded to destination {dst_ip} on {route['iface']}"})
                break

            # otherwise simulate forwarded to next-hop and loop continues (next iteration will find new route)
            trace.append({"location": route.get("name",f"Router-{hop_count}"), "action": f"Forwarded to {nh} via {route['iface']}"})
            # TTL already decremented above; continue loop
        return trace

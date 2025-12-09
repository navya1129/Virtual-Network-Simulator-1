from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import Optional
import os
from .tracer import PacketTracer

app = FastAPI(title="Virtual Packet Tracer")

# config paths (adjust if needed)
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DNS_CONF = os.path.join(BASE_DIR, "..", "configs", "dns.yml")
ROUTES_CONF = os.path.join(BASE_DIR, "..", "configs", "routes.yml")
FW_CONF = os.path.join(BASE_DIR, "..", "configs", "firewall.yml")

tracer = PacketTracer(DNS_CONF, ROUTES_CONF, FW_CONF)

class PacketIn(BaseModel):
    src_ip: str
    dst: str            # hostname or IP
    dst_port: int
    protocol: str
    ttl: Optional[int] = 8

@app.post("/trace")
def trace(packet: PacketIn):
    try:
        result = tracer.trace_packet(packet.dict())
        return {"trace": result}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

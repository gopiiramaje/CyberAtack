# main.py
import os
import time
import json
import asyncio
import random
from collections import deque
from datetime import datetime
from typing import Optional, Dict, Any

import httpx
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from sqlmodel import SQLModel, Field, create_engine, Session

# --------------------------------------------------------------------
# Config
# --------------------------------------------------------------------
DB_URL = os.getenv("DB_URL", "sqlite:///./attacks.db")
SEND_INTERVAL = 3
HISTORY_SIZE = 1000
ENABLE_GEOIP = True
GEOIP_URL = "http://ip-api.com/json/{ip}?fields=status,country,city,lat,lon,org"

# AbuseIPDB settings
ABUSEIPDB_KEY = os.getenv("ABUSEIPDB_KEY")  # set your key here or in .env
ABUSE_CONFIDENCE_MIN = 25
ABUSE_PER_PAGE = 100
FEED_CACHE_TTL = 60 * 5
_feed_cache: dict = {"ts": 0.0, "data": []}

# --------------------------------------------------------------------
# DB
# --------------------------------------------------------------------
connect_args = {"check_same_thread": False} if DB_URL.startswith("sqlite") else {}
engine = create_engine(DB_URL, echo=False, connect_args=connect_args)

class Event(SQLModel, table=True):
    id: Optional[int] = Field(default=None, primary_key=True)
    event_id: str
    timestamp: int
    time_human: str
    source: str
    target: str
    attack_type: str
    intensity: int
    src_geo_ip: Optional[str] = None
    src_geo_city: Optional[str] = None
    src_geo_country: Optional[str] = None
    src_geo_lat: Optional[float] = None
    src_geo_lon: Optional[float] = None
    dst_geo_lat: Optional[float] = None
    dst_geo_lon: Optional[float] = None

# --------------------------------------------------------------------
# App & state
# --------------------------------------------------------------------
app = FastAPI()
app.add_middleware(
    CORSMiddleware, allow_origins=["*"], allow_credentials=True,
    allow_methods=["*"], allow_headers=["*"],
)
clients: set[WebSocket] = set()
history: deque = deque(maxlen=HISTORY_SIZE)
GEO_CACHE: Dict[str, dict] = {}

# --------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------
async def fetch_geo(ip: str) -> Optional[dict]:
    if ip in GEO_CACHE:
        return GEO_CACHE[ip]
    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(GEOIP_URL.format(ip=ip))
            resp.raise_for_status()
            data = resp.json()
            if data.get("status") == "success":
                GEO_CACHE[ip] = data
                return data
    except:
        pass
    return None

def get_dummy_target_geo() -> dict:
    return random.choice([
        {"lat": 37.77, "lon": -122.42},
        {"lat": 40.71, "lon": -74.0},
        {"lat": 51.51, "lon": -0.13},
        {"lat": 35.68, "lon": 139.69},
        {"lat": -33.86, "lon": 151.21},
    ])

async def fetch_abuseipdb_feed() -> list:
    now = time.time()
    if _feed_cache["data"] and (now - _feed_cache["ts"] < FEED_CACHE_TTL):
        return _feed_cache["data"]

    if not ABUSEIPDB_KEY:
        return []

    try:
        url = "https://api.abuseipdb.com/api/v2/blacklist"
        headers = {
            "Accept": "application/json",
            "Key": ABUSEIPDB_KEY
        }
        params = {
            "confidenceMinimum": str(ABUSE_CONFIDENCE_MIN),
            "perPage": str(ABUSE_PER_PAGE)
        }
        async with httpx.AsyncClient(timeout=30.0) as client:
            resp = await client.get(url, headers=headers, params=params)
            resp.raise_for_status()
            data = await resp.json()
            items = []
            for rec in data.get("data", []):
                ip = rec.get("ipAddress") or rec.get("ip")
                if ip:
                    items.append({
                        "ip": ip,
                        "confidence": rec.get("abuseConfidenceScore", 1),
                        "country": rec.get("countryCode"),
                        "lastReported": rec.get("lastReportedAt")
                    })
            _feed_cache["data"], _feed_cache["ts"] = items, now
            return items
    except Exception as e:
        print("AbuseIPDB fetch error:", e)
        return _feed_cache.get("data", [])

async def broadcast(obj: dict):
    text = json.dumps(obj)
    dead = []
    for ws in list(clients):
        try:
            await ws.send_text(text)
        except:
            dead.append(ws)
    for ws in dead:
        clients.discard(ws)
        try:
            await ws.close()
        except:
            pass

def save_event_db(ev: dict):
    try:
        with Session(engine) as session:
            record = Event(
                event_id=ev["id"],
                timestamp=ev["timestamp"],
                time_human=ev["time_human"],
                source=ev["source"],
                target=ev["target"],
                attack_type=ev["attack_type"],
                intensity=ev["intensity"],
                src_geo_ip=ev.get("src_geo", {}).get("query"),
                src_geo_city=ev.get("src_geo", {}).get("city"),
                src_geo_country=ev.get("src_geo", {}).get("country"),
                src_geo_lat=ev.get("src_geo", {}).get("lat"),
                src_geo_lon=ev.get("src_geo", {}).get("lon"),
                dst_geo_lat=ev.get("dst_geo", {}).get("lat"),
                dst_geo_lon=ev.get("dst_geo", {}).get("lon"),
            )
            session.add(record)
            session.commit()
    except Exception as e:
        print("DB save error:", e)

# --------------------------------------------------------------------
# Producer
# --------------------------------------------------------------------
async def producer():
    print("Producer started")
    while True:
        feed = await fetch_abuseipdb_feed()
        if feed:
            rec = random.choice(feed)
            src_ip = rec.get("ip")
            intensity = rec.get("confidence", random.randint(1,10))
        else:
            src_ip = f"192.0.{random.randint(0,255)}.{random.randint(0,255)}"
            intensity = random.randint(1,10)

        src_geo = await fetch_geo(src_ip) if ENABLE_GEOIP else None
        target_geo = get_dummy_target_geo()

        event = {
            "type": "attack",
            "id": f"{int(time.time())}-{random.randint(1000,9999)}",
            "timestamp": int(time.time()),
            "time_human": datetime.utcnow().strftime("%H:%M:%S UTC"),
            "source": src_ip,
            "target": f"{target_geo['lat']},{target_geo['lon']}", # Keep this line for the table
            "attack_type": random.choice(["DDoS", "SQL Injection", "Phishing", "Malware"]),
            "intensity": intensity,
            "src_geo": src_geo,
            "dst_geo": target_geo # THIS is the key line. Ensure this is a dictionary with lat/lon.
        }

        history.appendleft(event)
        await broadcast(event)
        await asyncio.to_thread(save_event_db, event)
        await asyncio.sleep(SEND_INTERVAL)
# --------------------------------------------------------------------
# WebSocket
# --------------------------------------------------------------------
@app.websocket("/ws")
async def websocket_endpoint(ws: WebSocket):
    await ws.accept()
    clients.add(ws)
    try:
        for ev in list(history):
            await ws.send_text(json.dumps(ev))
        while True:
            try:
                msg = await ws.receive_text()
            except WebSocketDisconnect:
                break
    finally:
        clients.discard(ws)
        try: await ws.close()
        except: pass

# --------------------------------------------------------------------
# Startup
# --------------------------------------------------------------------
@app.on_event("startup")
async def startup():
    SQLModel.metadata.create_all(engine)
    asyncio.create_task(producer())

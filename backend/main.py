import base64
import hashlib
import io
import json
import struct
from datetime import datetime, timezone
from pathlib import Path
import asyncio
import urllib.request

import qrcode
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi import FastAPI, HTTPException, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse

app = FastAPI(title="KAVACH-PULSE Forensic Backend")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Simulated ATECC608B Hardware Keypair (ECDSA P-256)
PRIVATE_KEY = ec.generate_private_key(ec.SECP256R1())
PUBLIC_KEY_PEM = PRIVATE_KEY.public_key().public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo,
).decode()

PACKET_FORMAT = "!8sBBIffHHhHBB8s"
EVENT_LABELS = {
    1: "CRITICAL SOS — CASE 1: SUDDEN IMPACT / AMBUSH",
    2: "SILENT ALERT — CASE 2: POSSIBLE SEDATION / INCAPACITATION",
    3: "TAMPER BURST — STRAP-BREAK / SKIN-CONTACT LOSS",
}

EVENTS_LOG = []
PREV_HASH = "0" * 64
WS_CLIENTS: list[WebSocket] = []


def make_qr_base64(payload_str: str) -> str:
    img = qrcode.make(payload_str)
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


@app.get("/simulator")
def serve_simulator():
    sim_path = Path(__file__).resolve().parent.parent / "simulator" / "index.html"
    return FileResponse(sim_path)

@app.get("/dashboard")
def serve_dashboard():
    dash_path = Path(__file__).resolve().parent.parent / "dashboard" / "index.html"
    return FileResponse(dash_path)

@app.get("/vault")
def serve_vault():
    vault_path = Path(__file__).resolve().parent.parent / "digital-shield" / "vault.html"
    return FileResponse(vault_path)


@app.get("/api/events")
def get_events():
    return {"public_key_pem": PUBLIC_KEY_PEM, "events": EVENTS_LOG}

PUSH_TOPIC = "kavach-pulse-chennai-sos99"

def send_family_push_alert(record: dict):
    lat = record["location"]["lat"]
    lon = record["location"]["lon"]
    maps_url = f"https://www.google.com/maps?q={lat},{lon}"

    message = (
        f"{record['event_label']}\n"
        f"Device: {record['device_id']} | HR: {record['vitals']['heart_rate_bpm']} bpm | Impact: {record['vitals']['peak_impact_g']}G\n"
        f"Location: {maps_url}\n"
        f"BSA-63 Hash: {record['forensics']['event_hash'][:16]}..."
    ).encode("utf-8")

    req = urllib.request.Request(
        f"https://ntfy.sh/{PUSH_TOPIC}",
        data=message,
        headers={
            "Title": f"KAVACH-PULSE SOS [{record['event_id']}]",
            "Priority": "urgent",
            "Tags": "rotating_light,warning",
            "Click": maps_url,
        },
        method="POST",
    )
    try:
        urllib.request.urlopen(req, timeout=3)
    except Exception as e:
        print(f"Push notification skipped (offline?): {e}")



@app.post("/api/lora/ingest")
async def ingest_lora_packet(request: Request):
    global PREV_HASH
    raw = await request.body()

    if len(raw) != 40:
        raise HTTPException(
            status_code=400, detail=f"Expected exactly 40 bytes, received {len(raw)}"
        )

    (
        device_id,
        event_flag,
        meta_bits,
        ts,
        lat,
        lon,
        hr,
        hrv,
        temp_x10,
        g_x100,
        battery,
        seq,
        hw_tag,
    ) = struct.unpack(PACKET_FORMAT, raw)

    # 1. Build SHA-256 Hash Chain
    chain_input = f"{PREV_HASH}|{raw.hex()}".encode()
    event_hash = hashlib.sha256(chain_input).hexdigest()

    # 2. Sign with ECDSA (ATECC608B software twin)
    signature = PRIVATE_KEY.sign(event_hash.encode(), ec.ECDSA(hashes.SHA256())).hex()

    event_id = f"KP-EV-{len(EVENTS_LOG) + 1:04d}"
    iso_time = datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()

    # 3. Compact offline QR proof payload
    qr_payload = json.dumps(
        {
            "id": event_id,
            "dev": device_id.decode(errors="ignore").strip("\x00"),
            "evt": event_flag,
            "ts": ts,
            "gps": [round(lat, 5), round(lon, 5)],
            "hash": event_hash[:24],
            "sig": signature[:32],
            "law": "BSA-63/TN-Act-5-2025",
        },
        separators=(",", ":"),
    )

    record = {
        "event_id": event_id,
        "device_id": device_id.decode(errors="ignore").strip("\x00"),
        "event_code": event_flag,
        "event_label": EVENT_LABELS.get(event_flag, "UNKNOWN"),
        "meta_flags": {
            "opt_out_expired": bool(meta_bits & 1),
            "skin_contact_lost": bool(meta_bits & 2),
            "encrypted_audio_locked": bool(meta_bits & 4),
        },
        "timestamp_utc": iso_time,
        "location": {"lat": round(lat, 6), "lon": round(lon, 6)},
        "vitals": {
            "heart_rate_bpm": hr,
            "hrv_ms": hrv,
            "skin_temp_c": round(temp_x10 / 10.0, 1),
            "peak_impact_g": round(g_x100 / 100.0, 2),
        },
        "battery_pct": battery,
        "seq_num": seq,
        "raw_40b_hex": raw.hex(),
        "forensics": {
            "prev_hash": PREV_HASH,
            "event_hash": event_hash,
            "ecdsa_signature": signature,
            "legal_draft": "BSA Section 63 Certificate Ready | Tamil Nadu Act 5 of 2025",
            "qr_data_url": make_qr_base64(qr_payload),
        },
    }

    PREV_HASH = event_hash
    EVENTS_LOG.insert(0, record)

    # Broadcast live to connected responder dashboards
    for ws in list(WS_CLIENTS):
        try:
            await ws.send_json(record)
        except Exception:
            WS_CLIENTS.remove(ws)
    # Dispatch instant push alert to Safe-Circle / Family phone
    await asyncio.to_thread(send_family_push_alert, record)

    return record
    


@app.websocket("/ws/alerts")
async def websocket_alerts(ws: WebSocket):
    await ws.accept()
    WS_CLIENTS.append(ws)
    try:
        while True:
            await ws.receive_text()
    except WebSocketDisconnect:
        if ws in WS_CLIENTS:
            WS_CLIENTS.remove(ws)

PHASH_INDEX: list[dict] = []


def hamming_distance_hex(h1: str, h2: str) -> int:
    return bin(int(h1, 16) ^ int(h2, 16)).count("1")


@app.get("/phash")
def serve_phash():
    phash_path = Path(__file__).resolve().parent.parent / "digital-shield" / "phash.html"
    return FileResponse(phash_path)


@app.post("/api/phash/register")
async def register_phash(request: Request):
    data = await request.json()
    phash = data.get("phash", "").strip().lower()
    if len(phash) != 16:
        raise HTTPException(status_code=400, detail="Expected 16-char 64-bit hex hash")
    entry = {
        "hash_id": f"KP-HASH-{len(PHASH_INDEX) + 1:04d}",
        "phash": phash,
        "registered_utc": datetime.now(timezone.utc).isoformat(),
    }
    PHASH_INDEX.insert(0, entry)
    return entry


@app.post("/api/phash/check")
async def check_phash(request: Request):
    data = await request.json()
    candidate = data.get("phash", "").strip().lower()
    if len(candidate) != 16:
        raise HTTPException(status_code=400, detail="Expected 16-char 64-bit hex hash")

    best_match = None
    best_dist = 65
    for item in PHASH_INDEX:
        dist = hamming_distance_hex(candidate, item["phash"])
        if dist < best_dist:
            best_dist = dist
            best_match = item

    # Tier 1: Direct match (<=10 bits) | Tier 2: Adversarial evasion / heavy edit (11 to 22 bits)
    matched = best_match is not None and best_dist <= 22
    evasion_detected = 10 < best_dist <= 22 if matched else False
    similarity = round(((64 - best_dist) / 64) * 100, 1) if best_match else 0.0

    return {
        "matched": matched,
        "evasion_detected": evasion_detected,
        "hamming_distance": best_dist if best_match else None,
        "similarity_pct": similarity,
        "matched_entry": best_match if matched else None,
    }

def reflect_hash_horizontal(h_hex: str) -> str:
    val = int(h_hex, 16)
    out = 0
    for row in range(8):
        byte = (val >> (row * 8)) & 0xFF
        rev = int(f"{byte:08b}"[::-1], 2)
        out |= rev << (row * 8)
    return f"{out:016x}"


@app.get("/")
def serve_hub():
    hub_path = Path(__file__).resolve().parent.parent / "hub.html"
    return FileResponse(hub_path)


@app.get("/api/status")
def get_status():
    return {
        "events_count": len(EVENTS_LOG),
        "protected_hashes_count": len(PHASH_INDEX),
        "head_hash": PREV_HASH,
        "ws_clients": len(WS_CLIENTS),
    }


@app.post("/api/reset")
def reset_demo_state():
    global PREV_HASH
    EVENTS_LOG.clear()
    PHASH_INDEX.clear()
    PREV_HASH = "0" * 64
    return {"status": "reset_complete", "head_hash": PREV_HASH}


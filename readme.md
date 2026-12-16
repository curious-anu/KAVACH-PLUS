# 🛡️ KAVACH-PULSE
### Evidence-First Women’s Safety & Zero-Upload Digital Security Ecosystem

> **A hybrid edge-to-cloud safety architecture combining an autonomous off-grid wearable twin, a disguised survivor evidence vault, hardware-backed forensic logging (BSA §63), and zero-upload client-side perceptual hashing against non-consensual intimate imagery (NCII).**

---

## 🚨 The Problem: Three Real-World Failure Modes

Traditional personal safety apps and smartwatches fail during high-stress emergencies because they assume the victim has time, motor control, network connectivity, and an intact smartphone:

1. **Zero Reaction Time & Device Confiscation:** Over 70% of sudden ambushes and domestic assaults occur without warning. Perpetrators strip or smash the victim's smartphone first, while victims experience acute motor freeze—rendering manual panic buttons useless.
2. **The Chemical Sedation Blindspot:** Under spiked drinks or sedatives, victims exhibit unscheduled stillness and cardiac depression (bradycardia) rather than violent struggle, leaving conventional fall/impact trackers completely blind.
3. **The Admissibility & Cloud Privacy Paradox:**
   * Ordinary screenshots and call logs are easily deleted or rejected in court under the stringent electronic evidence rules of **Section 63(4) of the Bharatiya Sakshya Adhiniyam (BSA), 2023**.
   * Existing anti-NCII platforms force victims to upload sensitive private photos to external servers just to compute hashes, creating secondary leak vulnerabilities, while naive hashes fail against Gaussian blur, cropping, or color inversion.

---

## ✨ Core Features & Four Architectural Pillars

### 1. Virtual Wearable Twin & Autonomous Opt-Out Sentinel (`/simulator`)
* **2-of-3 Sensor Fusion Logic:** Evaluates high-G impact ($>6\text{G}$), abrupt immobility, and autonomic cardiac shock (HRV collapse / tachycardia) before triggering.
* **Case 1 — Sudden Ambush (5s Opt-Out Window):** Delivers a silent haptic pulse; the user taps *only* to cancel a false alarm. Unconsciousness or physical restraint automatically escalates a Critical SOS at `0s`.
* **Case 2 — Sedation / Bradycardia Detection:** Detects unscheduled stillness + heart-rate drop + skin-temperature dip, triggering a silent progressive LRA wake-check that does not alert the perpetrator.
* **Case 3 — Strap-Break Tamper Burst:** Instant `0s` transmission with last known GNSS coordinates if the conductive strap loop is severed.

### 2. Off-Grid 40-Byte Binary LoRa Protocol & Responder Console (`/dashboard`)
* **Ultra-Compact Wire Framing:** Serializes device telemetry into a fixed **40-byte big-endian binary frame** (`!8sBBIffHHhHBB8s`) over sub-GHz LoRa (865–867 MHz ISM band), achieving **1.5–3 km urban** and **10+ km line-of-sight** range in cellular dead zones.
* **Live Command & Triangulation:** Streams incoming alerts over WebSockets (`/ws/alerts`) onto an interactive OpenStreetMap console with live vitals and gateway telemetry.
* **3-Tier Dispatch & Instant Mobile Push:** Broadcasts live SOS alerts with Google Maps coordinates and forensic hashes directly to Safe-Circle / family phones via push notifications (`ntfy.sh`), local campus/transit security dashboards, and police ERSS-112 dispatch formats.
* **Tamper-Proof Hash Chain & Legal Draft Generator:** Links records via `SHA-256(prev_hash || raw_40b_hex)`, signs payloads with **ECDSA P-256** (emulating an `ATECC608B` secure element), embeds an offline-verifiable QR proof, and generates print-ready **BSA §63(4) Part A/Part B** certificates aligned with **Tamil Nadu Act No. 5 of 2025 (§7-B & §7-C)**.

### 3. Disguised Calculator Decoy Vault (`/vault`)
* **Zero-Suspicion Stealth UX:** Functions identically to a standard everyday calculator to survive abusive partner phone inspections.
* **Secret Evidence Locker (`2580=`):** Unlocks an encrypted, SHA-256-sealed incident locker for storing audio notes, photos, and timestamps, complete with a 1-tap **Quick Hide** button.
* **Silent Duress PIN (`9119=`):** Calmly resets the calculator display to `0` while silently dispatching a 40-byte Critical SOS packet to responders in the background.

### 4. Zero-Upload Client-Side Anti-NCII Shield (`/phash`)
* **100% Local Processing (0 Bytes Uploaded):** Downscales private images to $32 \times 32$ grayscale inside the browser's HTML5 `<canvas>` and extracts a **64-bit 2D Discrete Cosine Transform (DCT)** perceptual hash. Only the 16-character hex fingerprint is registered.
* **Adversarial Evasion Immunity:** Evaluates dual-polarity Hamming distance $\min(d, 64 - d)$ to detect **Gaussian blur**, social media re-compression, and **photo-negative color inversion** leaks.
* **Automated Legal Takedown:** Instantly drafts a 24-hour statutory removal notice citing **Section 79(3)(b) of the IT Act, 2000** and **Rule 3(2)(b) of the IT Intermediary Guidelines, 2021**.

---

## 🏗️ System Architecture & Wire Protocol

```text
┌─────────────────────────────┐       40-Byte Binary Frame       ┌──────────────────────────────┐
│   EDGE / VIRTUAL WRISTBAND  │  ─────────────────────────────▶  │    FASTAPI GATEWAY & CORE    │
│ • BMI270 IMU + MAX30102 PPG │     (!8sBBIffHHhHBB8s Struct)    │ • Struct Unpack & Validation │
│ • 5s Opt-Out / Sedation FSM │       Sub-GHz LoRa / HTTP        │ • SHA-256 Chain + ECDSA P256 │
└─────────────────────────────┘                                  └──────────────┬───────────────┘
                                                                                │
                 ┌──────────────────────────────────────────────────────────────┼──────────────────────────────┐
                 ▼                                                              ▼                              ▼
┌─────────────────────────────────┐                            ┌─────────────────────────────────┐   ┌────────────────────────┐
│   RESPONDER & LEGAL CONSOLE     │                            │   SAFE-CIRCLE MOBILE PUSH       │   │ ZERO-UPLOAD ANTI-NCII  │
│ • WebSocket Live Map (/dashboard│                            │ • Urgent Lock-Screen Alert      │   │ • Browser 2D-DCT pHash │
│ • Printable BSA §63(4) Draft    │                            │ • 1-Tap Google Maps + Hash      │   │ • IT Act §79 Notice    │
└─────────────────────────────────┘                            └─────────────────────────────────┘   └────────────────────────┘
```

### 40-Byte Binary LoRa Packet Structure (`!8sBBIffHHhHBB8s`)

| Byte Offset | Size | Field | Type | Description |
| :--- | :--- | :--- | :--- | :--- |
| `0 – 7` | 8 B | `device_id` | `char[8]` | Wearable identifier (e.g., `KP-00001`) |
| `8` | 1 B | `event_flag` | `uint8` | `1`: Ambush/Impact, `2`: Sedation, `3`: Strap Tamper |
| `9` | 1 B | `meta_bits` | `uint8` | Status bitmask (opt-out expired, skin-loss, audio lock) |
| `10 – 13` | 4 B | `timestamp` | `uint32` | Unix epoch timestamp (UTC) |
| `14 – 21` | 8 B | `lat`, `lon` | `2 × float32` | IEEE-754 GNSS latitude & longitude |
| `22 – 29` | 8 B | `vitals` | `uint16/int16` | Heart rate (bpm), HRV (ms), Skin Temp ($\times 10$), Impact G ($\times 100$) |
| `30 – 31` | 2 B | `battery`, `seq` | `2 × uint8` | Battery percentage & rolling packet sequence counter |
| `32 – 39` | 8 B | `hw_tag` | `bytes[8]` | Hardware authentication tag from secure element |

---

## 🛠️ Tech Stack & Production Hardware Mapping

| Subsystem | Prototype Implementation | Target Production Hardware |
| :--- | :--- | :--- |
| **Edge Twin & Sensing** | HTML5, Vanilla JS (`DataView` binary packing, `ArrayBuffer`), Web Vibration API | Nordic **nRF52840** / ESP32-C3, Bosch **BMI270** IMU, Maxim **MAX30102** PPG, NTC Thermistor |
| **Off-Grid Radio** | Python `struct` binary framing (`!8sBBIffHHhHBB8s`) | Semtech **SX1262 / SX1278** Sub-GHz LoRa (865–867 MHz) + Campus/Transit Gateways |
| **Backend & Streaming** | Python 3, **FastAPI**, **Uvicorn**, **WebSockets** | Cloud / Municipal Command Gateway + ERSS-112 Integration |
| **Forensics & Crypto** | Python `cryptography` (**ECDSA P-256**), `hashlib` (**SHA-256**), Web Crypto API, `qrcode` | Microchip **ATECC608B** Cryptographic Co-Processor |
| **Signal Processing & UI** | HTML5 `<canvas>` (2D-DCT 8×8 extraction + `BigInt` Hamming distance), **Leaflet.js**, `ntfy.sh` | Android / iOS Client SDK |

### Unit Economics & Hardware BOM
* **Current Software & Digital Twin MVP:** **₹0** (runs locally with open-source tooling).
* **Lab Breadboard Hardware MVP:** **~₹2,000 – ₹3,500** per unit (off-the-shelf dev boards & breakout sensors).
* **Mass-Production Custom PCB BOM (5,000+ units):** **~₹600 – ₹750** per unit.

---

## 🚀 Quickstart & Local Setup

### Prerequisites
* Python 3.10+
* Modern web browser (Chrome / Edge / Firefox)
* Optional: Free **ntfy** mobile app (Android/iOS) for live phone push alerts

### 1. Install Dependencies
```bash
pip install fastapi uvicorn websockets cryptography qrcode[pil]
```

### 2. Start the Backend Server
```bash
cd kavach-plus
python -m uvicorn backend.main:app --host 127.0.0.1 --port 8080 --reload
```
*(Note: If port `8080` is occupied on Windows, substitute `--port 5500`.)*

### 3. Access the Unified Mission Control Hub
Open your browser and navigate to **`http://127.0.0.1:8080/`** to launch all four pillars from a single dashboard:

| Route | Module | Purpose |
| :--- | :--- | :--- |
| **`/`** | **Mission Control Hub** | Unified launcher, live event/hash counters, and 1-click Demo State Reset |
| **`/simulator`** | **Virtual Wristband Twin** | Trigger Case 1 (Ambush), Case 2 (Sedation), and Case 3 (Strap Tamper) |
| **`/dashboard`** | **Responder & Legal Console** | Live WebSocket map, SHA-256 chain verifier, QR proof & BSA §63(4) draft |
| **`/vault`** | **Disguised Calculator Vault** | Working calculator (`2580=` unlocks evidence locker; `9119=` fires silent SOS) |
| **`/phash`** | **Zero-Upload Anti-NCII Shield** | Client-side DCT perceptual hashing, blur/inversion matcher & IT Act §79 notice |

---

## 🎬 3-Minute Live Demo Walkthrough

1. **Off-Grid Ambush & Phone Push (`0:00 – 0:50`):**
   * Subscribe to your `PUSH_TOPIC` in the **ntfy** mobile app.
   * Open `/dashboard` and `/simulator` side-by-side. Trigger **Case 1** and leave hands off for 5 seconds to demonstrate the opt-out auto-escalation, live map pin, 40-byte hex payload, and instant mobile push notification.
2. **Sedation Blindspot & Legal Forensics (`0:50 – 1:35`):**
   * Trigger **Case 2** on `/simulator` to demonstrate silent wake-check escalation for bradycardia/spiked drinks.
   * Click **Export Printable BSA §63 Legal Draft** on `/dashboard` to display the Part A/Part B countersignature bundle and embedded QR verification code.
3. **Domestic Abuse Stealth UX (`1:35 – 2:15`):**
   * Open `/vault`, perform normal arithmetic (`15+25=`), type **`9119=`** to dispatch a silent duress SOS while remaining disguised as a calculator, then type **`2580=`** to reveal the SHA-256 evidence locker.
4. **Zero-Upload Adversarial Anti-NCII (`2:15 – 3:00`):**
   * Open `/phash` with Browser DevTools (`F12` $\rightarrow$ **Network** tab) visible. Register a photo and verify **0 image bytes** are transmitted. Upload a blurred or color-inverted variant to trigger the adversarial leak alert and generate a 24-hour **IT Act §79** takedown notice.

---

## ⚖️ Statutory & Regulatory Alignment
* **Bharatiya Sakshya Adhiniyam (BSA), 2023 — Section 63(4):** Automated generation of Part A (hash disclosure) and Part B (cryptographic signature verification) electronic evidence certificates at capture time.
* **Tamil Nadu Prohibition of Harassment of Woman (Amendment) Act, 2025 (Act No. 5 of 2025):** Formatted to support cognizable/non-bailable FIR registration under **§7-B** and ex-parte Protection Orders against electronic/physical contact under **§7-C**.
* **Information Technology Act, 2000 — Section 79(3)(b) & IT Rules, 2021 — Rule 3(2)(b):** Automated 24-hour intermediary takedown notices for non-consensual intimate imagery.
# 🌐 Realtime Cyber-Attack Dashboard

A FastAPI + WebSocket backend that streams simulated global cyber-attack events  
to a live, map-based frontend.
---

## Features

* **Live feed** of simulated attacks using public IP-blacklist sources.
* **WebSocket push**: map and table update instantly without page refresh.
* **SQLite persistence** using [SQLModel](https://sqlmodel.tiangolo.com/).
* **Geo-IP lookup** (ip-api.com) for country/city/coordinates.
* **Frontend** built with plain HTML/JS + [Leaflet](https://leafletjs.com/) for world map.

---

## Requirements

* Python 3.9+
* [pip](https://pip.pypa.io/en/stable/)
* (Optional) AbuseIPDB API key for richer feed data.

---

## 1️⃣  Setup

Clone the repo and create a virtual environment:

```bash
git clone https://github.com/yourname/cyber-map.git
cd cyber-map
python -m venv venv
source venv/bin/activate   # Windows: .\venv\Scripts\activate
pip install -r requirements.txt

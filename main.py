import csv
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path
from threading import Lock

import joblib
import numpy as np
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field


# =====================================================
# 1. KONFIGURASI SISTEM
# =====================================================

BASE_DIR = Path(__file__).resolve().parent.parent
MODEL_PATH = BASE_DIR / "models" / "sentinelai_random_forest.pkl"
FEATURE_PATH = BASE_DIR / "models" / "sentinelai_features.json"
LOG_DIR = BASE_DIR / "logs"
LOG_DIR.mkdir(parents=True, exist_ok=True)
ALERT_FILE = LOG_DIR / "sentinelai_alerts.csv"

CSV_FIELDS = [
    "alert_id",
    "timestamp",
    "detected_at",
    "event_timestamp",
    "mttd_seconds",
    "prediction",
    "threat_score",
    "confidence",
    "severity",
    "status",
    "response_action",
    "response_started_at",
    "response_completed_at",
    "response_time_seconds",
]

log_lock = Lock()


def utc_now():
    return datetime.now(timezone.utc)


def parse_timestamp(value):
    """Parse ISO-8601 timestamp and require timezone information."""
    if value in (None, ""):
        return None
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError("event_timestamp harus menggunakan format ISO-8601") from exc
    if parsed.tzinfo is None:
        raise ValueError("event_timestamp harus menyertakan zona waktu, misalnya +07:00 atau Z")
    return parsed.astimezone(timezone.utc)


def migrate_alert_csv():
    """Add new timestamp columns while preserving all existing alert rows."""
    with log_lock:
        if not ALERT_FILE.exists() or ALERT_FILE.stat().st_size == 0:
            with open(ALERT_FILE, "w", newline="", encoding="utf-8") as file:
                writer = csv.DictWriter(file, fieldnames=CSV_FIELDS)
                writer.writeheader()
            return

        with open(ALERT_FILE, "r", newline="", encoding="utf-8-sig") as file:
            reader = csv.DictReader(file)
            old_rows = list(reader)
            old_fields = reader.fieldnames or []

        if old_fields == CSV_FIELDS:
            return

        migrated_rows = []
        for old in old_rows:
            row = {field: old.get(field, "") or "" for field in CSV_FIELDS}
            # Existing timestamp is the best available detection-time record.
            if not row["detected_at"]:
                row["detected_at"] = row["timestamp"]
            migrated_rows.append(row)

        temp_file = ALERT_FILE.with_suffix(".csv.tmp")
        with open(temp_file, "w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=CSV_FIELDS)
            writer.writeheader()
            writer.writerows(migrated_rows)
        temp_file.replace(ALERT_FILE)


# =====================================================
# 2. MEMUAT MODEL DAN FITUR
# =====================================================

if not MODEL_PATH.exists():
    raise FileNotFoundError(f"Model tidak ditemukan: {MODEL_PATH}")
if not FEATURE_PATH.exists():
    raise FileNotFoundError(f"File fitur tidak ditemukan: {FEATURE_PATH}")

model = joblib.load(MODEL_PATH)
with open(FEATURE_PATH, "r", encoding="utf-8") as file:
    feature_info = json.load(file)
FEATURES = feature_info["features"]

if len(FEATURES) != 78:
    raise ValueError(f"Jumlah fitur tidak sesuai. Ditemukan: {len(FEATURES)}")

migrate_alert_csv()


# =====================================================
# 3. FASTAPI APPLICATION
# =====================================================

app = FastAPI(
    title="SentinelAI",
    description="AI-Based Intrusion Detection and Response System",
    version="2.1.0",
)


# =====================================================
# 4. INPUT SCHEMA
# =====================================================

class TrafficInput(BaseModel):
    features: dict[str, float]
    # Optional waktu awal kejadian dari test harness/sumber telemetry.
    # Jika tidak tersedia, MTTD tidak dihitung.
    event_timestamp: str | None = None


class ResponseInput(BaseModel):
    alert_id: str = Field(min_length=1)
    approved: bool
    action: str = "SIMULATE_BLOCK"


# =====================================================
# 5. FUNGSI ALERT LOGGING
# =====================================================

def save_alert(prediction, threat_score, confidence, event_timestamp=None):
    detected_dt = utc_now()
    detected_at = detected_dt.isoformat()
    event_dt = parse_timestamp(event_timestamp)
    event_value = event_dt.isoformat() if event_dt else ""
    mttd = round((detected_dt - event_dt).total_seconds(), 6) if event_dt else ""
    if mttd != "" and mttd < 0:
        raise ValueError("event_timestamp tidak boleh lebih baru daripada waktu deteksi")

    alert_id = str(uuid.uuid4())[:8].upper()
    if prediction == "BENIGN":
        severity = "NORMAL"
    elif threat_score >= 0.90:
        severity = "HIGH"
    elif threat_score >= 0.50:
        severity = "MEDIUM"
    else:
        severity = "LOW"

    alert = {
        "alert_id": alert_id,
        "timestamp": detected_at,
        "detected_at": detected_at,
        "event_timestamp": event_value,
        "mttd_seconds": mttd,
        "prediction": str(prediction),
        "threat_score": round(float(threat_score), 6),
        "confidence": round(float(confidence), 6),
        "severity": severity,
        "status": "DETECTED",
        "response_action": "NONE",
        "response_started_at": "",
        "response_completed_at": "",
        "response_time_seconds": "",
    }

    with log_lock:
        with open(ALERT_FILE, "a", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=CSV_FIELDS)
            writer.writerow(alert)
    return alert


# =====================================================
# 6. FUNGSI MEMBACA DAN MEMPERBARUI ALERT
# =====================================================

def read_alerts():
    with log_lock:
        with open(ALERT_FILE, "r", newline="", encoding="utf-8") as file:
            return list(csv.DictReader(file))


def update_alert(
    alert_id,
    status,
    response_action,
    response_started_at=None,
    response_completed_at=None,
    response_time_seconds=None,
):
    # Read-modify-write happens under one lock to avoid concurrent CSV updates.
    with log_lock:
        with open(ALERT_FILE, "r", newline="", encoding="utf-8") as file:
            alerts = list(csv.DictReader(file))

        found = False
        for alert in alerts:
            if alert.get("alert_id") == alert_id:
                alert["status"] = status
                alert["response_action"] = response_action
                if response_started_at is not None:
                    alert["response_started_at"] = response_started_at
                if response_completed_at is not None:
                    alert["response_completed_at"] = response_completed_at
                if response_time_seconds is not None:
                    alert["response_time_seconds"] = response_time_seconds
                found = True
                break

        if not found:
            raise HTTPException(status_code=404, detail="Alert ID tidak ditemukan")

        temp_file = ALERT_FILE.with_suffix(".csv.tmp")
        with open(temp_file, "w", newline="", encoding="utf-8") as file:
            writer = csv.DictWriter(file, fieldnames=CSV_FIELDS)
            writer.writeheader()
            writer.writerows(alerts)
        temp_file.replace(ALERT_FILE)


# =====================================================
# 7. HOME ENDPOINT
# =====================================================

@app.get("/")
def home():
    return {
        "system": "SentinelAI",
        "status": "running",
        "model": "Random Forest",
        "version": "2.1.0",
    }


# =====================================================
# 8. HEALTH CHECK
# =====================================================

@app.get("/health")
def health():
    return {
        "status": "healthy",
        "model_loaded": True,
        "features": len(FEATURES),
        "classes": model.classes_.tolist(),
        "alert_logging": ALERT_FILE.exists(),
    }


# =====================================================
# 9. AI INFERENCE AND ALERT DETECTION
# =====================================================

@app.post("/predict")
def predict(data: TrafficInput):
    missing = [feature for feature in FEATURES if feature not in data.features]
    extra = [feature for feature in data.features if feature not in FEATURES]

    if missing:
        raise HTTPException(
            status_code=400,
            detail={"message": "Missing required features", "missing_features": missing},
        )
    if extra:
        raise HTTPException(
            status_code=400,
            detail={"message": "Unexpected features", "extra_features": extra},
        )

    try:
        values = [float(data.features[feature]) for feature in FEATURES]
        if not np.isfinite(values).all():
            raise ValueError("Features must be finite numbers")

        X_input = np.array(values).reshape(1, -1)
        prediction = str(model.predict(X_input)[0])
        probabilities = model.predict_proba(X_input)[0]
        scores = {
            str(label): round(float(probability), 6)
            for label, probability in zip(model.classes_, probabilities)
        }
        threat_score = round(float(1 - scores.get("BENIGN", 0)), 6)
        confidence = round(float(max(probabilities)), 6)

        alert = save_alert(
            prediction,
            threat_score,
            confidence,
            data.event_timestamp,
        )

        return {
            "system": "SentinelAI",
            "prediction": prediction,
            "threat_score": threat_score,
            "confidence": confidence,
            "class_probabilities": scores,
            "alert": alert,
        }
    except (TypeError, ValueError) as error:
        raise HTTPException(status_code=400, detail=str(error))


# =====================================================
# 10. SIEM - ALERT MANAGEMENT
# =====================================================

@app.get("/alerts")
def get_alerts():
    alerts = read_alerts()
    return {"total_alerts": len(alerts), "alerts": alerts}


@app.get("/alerts/{alert_id}")
def get_alert_detail(alert_id: str):
    for alert in read_alerts():
        if alert["alert_id"] == alert_id:
            return alert
    raise HTTPException(status_code=404, detail="Alert tidak ditemukan")


# =====================================================
# 11. SOAR - HUMAN-IN-THE-LOOP SIMULATION
# =====================================================

@app.post("/respond")
def respond(data: ResponseInput):
    alerts = read_alerts()
    selected_alert = next((a for a in alerts if a["alert_id"] == data.alert_id), None)
    if selected_alert is None:
        raise HTTPException(status_code=404, detail="Alert tidak ditemukan")
    if selected_alert["prediction"] == "BENIGN":
        raise HTTPException(status_code=400, detail="Trafik BENIGN tidak memerlukan mitigasi")
    if data.action != "SIMULATE_BLOCK":
        raise HTTPException(status_code=400, detail="Aksi belum didukung")

    response_started_dt = utc_now()
    response_started_at = response_started_dt.isoformat()

    if not data.approved:
        update_alert(
            data.alert_id,
            "PENDING_REVIEW",
            "AWAITING_HUMAN_APPROVAL",
            response_started_at=response_started_at,
        )
        return {
            "system": "SentinelAI SOAR",
            "alert_id": data.alert_id,
            "status": "pending",
            "message": "Menunggu persetujuan operator",
            "response_started_at": response_started_at,
            "response_completed_at": None,
            "real_firewall_modified": False,
        }

    # Simulasi tindakan; tidak mengubah firewall atau memblokir jaringan nyata.
    response_completed_dt = utc_now()
    response_completed_at = response_completed_dt.isoformat()
    response_time = round((response_completed_dt - response_started_dt).total_seconds(), 6)

    update_alert(
        data.alert_id,
        "MITIGATION_SIMULATED",
        "SIMULATE_BLOCK",
        response_started_at=response_started_at,
        response_completed_at=response_completed_at,
        response_time_seconds=response_time,
    )

    return {
        "system": "SentinelAI SOAR",
        "alert_id": data.alert_id,
        "status": "MITIGATION_SIMULATED",
        "action": "SIMULATE_BLOCK",
        "message": "Simulasi mitigasi berhasil setelah persetujuan operator",
        "real_firewall_modified": False,
        "response_started_at": response_started_at,
        "response_completed_at": response_completed_at,
        "response_time_seconds": response_time,
    }


# =====================================================
# 12. SYSTEM INFORMATION
# =====================================================

@app.get("/system/info")
def system_info():
    return {
        "system": "SentinelAI",
        "model_type": type(model).__name__,
        "feature_count": len(FEATURES),
        "classes": model.classes_.tolist(),
        "alert_storage": str(ALERT_FILE),
        "response_mode": "Human-in-the-Loop Simulation",
        "timestamp_metrics": ["MTTD (requires event_timestamp)", "MTTR (simulated response duration)"],
    }

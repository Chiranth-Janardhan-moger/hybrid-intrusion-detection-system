#!/usr/bin/env python3
"""
Persistent stdin/stdout JSON-lines worker for the Hybrid IDS Python pipeline.
Keeps config.yaml, Suricata local rules, feature schema, and the Random Forest
model cached in memory across requests so Node avoids spawning a fresh Python
process per PCAP/HTTP inspection.
"""
import json
import os
import sys

from backend.app.config_loader import load_config
from backend.app.main import DB_PATH, MODEL_PATH, RULES_PATH, process_pcap_bytes_pipeline
from ml.infer import _load_json_cached
from suricata.runner import parse_suricata_rules


def warm_caches() -> None:
    load_config()
    if os.path.exists(RULES_PATH):
        parse_suricata_rules(RULES_PATH)
    cfg = load_config()
    schema_path = cfg["ml"].get("feature_schema_path", "models/feature_schema.json")
    if os.path.exists(schema_path):
        _load_json_cached(schema_path)
    if os.path.exists(MODEL_PATH):
        _load_json_cached(MODEL_PATH)


def handle_request(req: dict) -> dict:
    req_id = req.get("id")
    op = req.get("op")

    if op == "ping":
        return {"id": req_id, "ok": True, "status": "ready"}

    if op == "get_config":
        cfg_data = load_config()
        if os.path.exists(MODEL_PATH):
            try:
                m_obj = _load_json_cached(MODEL_PATH)
                if "probability_threshold" in m_obj:
                    cfg_data["ml"]["probability_threshold"] = float(m_obj["probability_threshold"])
            except Exception:
                pass
        return {"id": req_id, "ok": True, "data": cfg_data}

    if op == "process_pcap":
        pcap_file = req["pcap_file"]
        with open(pcap_file, "rb") as pf:
            raw_bytes = pf.read()
        result = process_pcap_bytes_pipeline(
            filename=req.get("filename", "capture.pcap"),
            data=raw_bytes,
            db_path=req.get("db_path", DB_PATH),
            force_suricata_unavailable=bool(req.get("suricata_unavailable", False)),
            force_model_missing=bool(req.get("model_missing", False)),
            job_id=req.get("job_id"),
            created_at_override=req.get("created_at"),
        )
        return {
            "id": req_id,
            "ok": True,
            "job_id": result["id"],
            "processing_time_ms": result["processing_time_ms"],
        }

    return {"id": req_id, "ok": False, "error": f"Unknown worker op: {op}"}


def main() -> None:
    proto_out = sys.stdout
    sys.stdout = sys.stderr

    try:
        warm_caches()
    except Exception as exc:
        sys.stderr.write(f"[worker] warmup warning: {exc}\n")
        sys.stderr.flush()

    for line in sys.stdin:
        raw = line.strip()
        if not raw:
            continue
        req_id = None
        try:
            req = json.loads(raw)
            req_id = req.get("id")
            resp = handle_request(req)
        except Exception as exc:
            resp = {"id": req_id, "ok": False, "error": str(exc)}
        proto_out.write(json.dumps(resp) + "\n")
        proto_out.flush()


if __name__ == "__main__":
    main()

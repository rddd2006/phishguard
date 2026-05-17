"""Dashboard statistics endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from backend.app.db.database import get_db
from backend.app.db import crud
from backend.app.db.models import Scan

router = APIRouter()


@router.get("/stats")
def get_stats(db: Session = Depends(get_db)):
    counts = crud.count_scans(db)

    # Scans over time (last 30 days, grouped by date)
    rows = db.execute(
        text(
            "SELECT date(created_at) as d, count(*) as c "
            "FROM scans "
            "GROUP BY date(created_at) "
            "ORDER BY d DESC "
            "LIMIT 30"
        )
    ).fetchall()
    scans_over_time = [{"date": str(r[0]), "count": r[1]} for r in reversed(rows)]

    # Top flagged domains
    top = (
        db.query(Scan.registered_domain, func.count(Scan.id).label("cnt"))
        .filter(Scan.verdict.in_(["suspicious", "malicious"]))
        .group_by(Scan.registered_domain)
        .order_by(func.count(Scan.id).desc())
        .limit(10)
        .all()
    )
    top_domains = [{"domain": r[0] or "unknown", "count": r[1]} for r in top]

    return {
        "total_scans":           counts["total"],
        "benign_count":          counts["benign"],
        "suspicious_count":      counts["suspicious"],
        "malicious_count":       counts["malicious"],
        "average_response_time_ms": counts["avg_response_time_ms"],
        "risk_distribution": [
            {"name": "Benign",     "value": counts["benign"]},
            {"name": "Suspicious", "value": counts["suspicious"]},
            {"name": "Malicious",  "value": counts["malicious"]},
        ],
        "scans_over_time":       scans_over_time,
        "top_flagged_domains":   top_domains,
    }

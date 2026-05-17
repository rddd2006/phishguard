"""Report endpoints."""

from __future__ import annotations

import json

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from sqlalchemy.orm import Session

from backend.app.db.database import get_db
from backend.app.db import crud

router = APIRouter()


@router.get("/reports/{scan_id}")
def get_report(scan_id: str, db: Session = Depends(get_db)):
    report = crud.get_report(db, scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found.")
    return json.loads(report.report_json)


@router.get("/reports/{scan_id}/download")
def download_report(scan_id: str, format: str = "json", db: Session = Depends(get_db)):
    report = crud.get_report(db, scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Report not found.")
    data = json.loads(report.report_json)

    if format == "csv":
        import csv
        import io
        output = io.StringIO()
        flat = {
            "report_id":       data.get("report_id"),
            "scan_id":         data.get("scan_id"),
            "generated_at":    data.get("generated_at"),
            "verdict":         data.get("verdict"),
            "final_risk_score": data.get("final_risk_score"),
            "ml_score":        data.get("ml_verdict", {}).get("ml_score"),
            "summary":         data.get("executive_summary"),
        }
        writer = csv.DictWriter(output, fieldnames=flat.keys())
        writer.writeheader()
        writer.writerow(flat)
        return JSONResponse(
            content={"csv": output.getvalue()},
            headers={"Content-Disposition": f"attachment; filename=report_{scan_id}.csv"},
        )

    return JSONResponse(
        content=data,
        headers={"Content-Disposition": f"attachment; filename=report_{scan_id}.json"},
    )

"""
ML model service for PhishGuard.

Loads the serialized model at startup and provides phishing probability
inference. Uses the SAME feature extraction as ml/train.py via phishguard_core.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Optional

import numpy as np

logger = logging.getLogger("phishguard.model")

_ARTIFACTS = Path(__file__).parent.parent / "artifacts"
_MODEL_PATH = _ARTIFACTS / "phishguard_model.joblib"
_COLS_PATH  = _ARTIFACTS / "feature_columns.json"

_model = None
_feature_columns: list[str] = []
_model_version: str = "unknown"
_model_available: bool = False


def load_model() -> None:
    """Load model artifact at application startup."""
    global _model, _feature_columns, _model_version, _model_available

    if not _MODEL_PATH.exists():
        logger.warning(
            "Model artifact not found at %s. "
            "Run `python ml/train.py` to generate it. "
            "ML scoring will be unavailable.",
            _MODEL_PATH,
        )
        _model_available = False
        return

    try:
        import joblib
        _model = joblib.load(_MODEL_PATH)
        logger.info("Model loaded from %s", _MODEL_PATH)
    except Exception as exc:
        logger.error("Failed to load model: %s", exc)
        _model_available = False
        return

    if _COLS_PATH.exists():
        with open(_COLS_PATH) as f:
            _feature_columns = json.load(f)
    else:
        from phishguard_core.features import FEATURE_COLUMNS
        _feature_columns = FEATURE_COLUMNS
        logger.warning("feature_columns.json not found; using defaults from source.")

    # Derive version from mtime
    mtime = _MODEL_PATH.stat().st_mtime
    from datetime import datetime, timezone
    _model_version = datetime.fromtimestamp(mtime, tz=timezone.utc).strftime(
        "xgboost-%Y-%m-%d"
    )
    _model_available = True
    logger.info("Model ready. Version: %s  Features: %d", _model_version, len(_feature_columns))


def predict(features: dict) -> dict:
    """
    Run phishing inference on a feature dictionary.

    Returns:
        {
            "ml_score": float,          # phishing probability 0-1
            "ml_prediction": str,       # "phishing" | "legitimate"
            "model_version": str,
            "available": bool,
        }
    """
    if not _model_available or _model is None:
        return {
            "ml_score": None,
            "ml_prediction": None,
            "model_version": None,
            "available": False,
        }

    try:
        # Build input vector in training column order
        row = [features.get(col, 0) for col in _feature_columns]
        X = np.array([row], dtype=float)
        prob = float(_model.predict_proba(X)[0][1])
        label = "phishing" if prob >= 0.5 else "legitimate"
        return {
            "ml_score": round(prob, 4),
            "ml_prediction": label,
            "model_version": _model_version,
            "available": True,
        }
    except Exception as exc:
        logger.error("Inference error: %s", exc)
        return {
            "ml_score": None,
            "ml_prediction": None,
            "model_version": _model_version,
            "available": False,
        }

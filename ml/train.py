"""
PhishGuard ML Training Pipeline

Usage:
    python ml/train.py
    python ml/train.py --phishing data/raw/phishing_urls.csv \
                       --legit data/raw/legitimate_urls.csv \
                       --output backend/app/artifacts

Trains Logistic Regression, Random Forest, and XGBoost classifiers.
Selects best model by F1, saves artifacts to --output directory.

IMPORTANT: Only real, measured metrics are saved. No fabricated numbers.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# Allow importing phishguard_core from project root
sys.path.insert(0, str(Path(__file__).parent.parent))

import pandas as pd
import joblib

from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score,
    f1_score, roc_auc_score, confusion_matrix,
    classification_report,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

try:
    from xgboost import XGBClassifier
    _XGB = True
except ImportError:
    _XGB = False
    print("⚠  XGBoost not installed. Falling back to Random Forest.")

from phishguard_core.features import extract_features, FEATURE_COLUMNS


# ─── Default dataset paths ───────────────────────────────────────────────────
RAW_DATA_DIR = Path("data/raw")
SAMPLE_PHISHING = Path("data/sample/phishing_sample.csv")
SAMPLE_LEGIT = Path("data/sample/legitimate_sample.csv")
DEFAULT_OUTPUT = Path("backend/app/artifacts")

PHISHING_CANDIDATES = [
    RAW_DATA_DIR / "verified_online.csv",
    RAW_DATA_DIR / "phishing_urls.csv",
    RAW_DATA_DIR / "phishing.csv",
    RAW_DATA_DIR / "urlhaus.csv",
    RAW_DATA_DIR / "dataset.csv",
]

LEGIT_CANDIDATES = [
    RAW_DATA_DIR / "top-1m.csv",
    RAW_DATA_DIR / "top-1m.csv" / "top-1m.csv",
    RAW_DATA_DIR / "tranco.csv",
    RAW_DATA_DIR / "legitimate_urls.csv",
    RAW_DATA_DIR / "legitimate.csv",
    RAW_DATA_DIR / "benign.csv",
    RAW_DATA_DIR / "dataset.csv",
]

_POSITIVE_LABELS = {"1", "true", "phish", "phishing", "malicious", "bad"}
_NEGATIVE_LABELS = {"0", "false", "benign", "legit", "legitimate", "safe", "good"}
_BENIGN_PATHS = [
    "",
    "/",
    "/home",
    "/login",
    "/products/item123",
    "/search?q=test",
    "/watch?v=abc123",
    "/docs/index.html",
    "/account/settings",
    "/api/v1/user",
]


def resolve_dataset_path(
    explicit_path: Optional[Path],
    candidates: list[Path],
    fallback: Path,
) -> Optional[Path]:
    """Resolve dataset path by explicit arg, raw data candidates, then sample fallback."""
    if explicit_path is not None:
        return explicit_path

    for candidate in candidates:
        if candidate.exists():
            return candidate

    return fallback if fallback.exists() else None


def _normalize_columns(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df.columns = [str(col).strip().lower() for col in df.columns]
    return df


def _looks_like_urlish(value: str) -> bool:
    value = value.strip().lower()
    if not value or " " in value:
        return False
    return "://" in value or "." in value


def _infer_url_column(df: pd.DataFrame, default_label: int) -> Optional[str]:
    preferred = ("url", "domain", "host", "hostname", "link", "uri", "website")
    for col in preferred:
        if col in df.columns:
            return col

    if df.shape[1] == 1:
        return str(df.columns[0])

    if default_label == 0 and df.shape[1] >= 2:
        first_col = df.columns[0]
        first_values = df[first_col].dropna().astype(str).head(20)
        if not first_values.empty and all(value.isdigit() for value in first_values):
            return str(df.columns[1])

    best_col = None
    best_score = -1
    for col in df.columns:
        sample = df[col].dropna().astype(str).head(50)
        if sample.empty:
            continue
        score = sum(_looks_like_urlish(value) for value in sample)
        if score > best_score:
            best_score = score
            best_col = str(col)

    return best_col if best_score > 0 else None


def _extract_label_series(df: pd.DataFrame, default_label: int) -> pd.Series:
    for col in ("label", "class", "target", "status", "result"):
        if col not in df.columns:
            continue

        series = df[col]
        if pd.api.types.is_numeric_dtype(series):
            return series.fillna(default_label).astype(int).clip(0, 1)

        normalized = series.astype(str).str.strip().str.lower()
        mapped = normalized.map(
            lambda value: 1 if value in _POSITIVE_LABELS
            else 0 if value in _NEGATIVE_LABELS
            else default_label
        )
        return mapped.astype(int)

    return pd.Series(default_label, index=df.index, dtype=int)


def _make_realistic_benign_url(domain: str) -> str:
    """Turn a bare domain into a deterministic but realistic benign URL."""
    digest = hashlib.sha256(domain.encode("utf-8")).digest()
    scheme = "https://" if digest[0] % 2 else "http://"
    path = _BENIGN_PATHS[digest[1] % len(_BENIGN_PATHS)]
    return f"{scheme}{domain}{path}"


def _coerce_url(value: object, default_label: int) -> Optional[str]:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return None

    text = str(value).strip().lower()
    if not text or text in {"nan", "none"}:
        return None

    if "://" in text:
        return text

    if "." in text and " " not in text:
        if default_label == 0:
            return _make_realistic_benign_url(text)
        return f"http://{text}"

    return None


def read_url_dataset(path: Path, default_label: int) -> pd.DataFrame:
    """Read a phishing or legitimate dataset from common CSV layouts."""
    attempts: list[pd.DataFrame] = []
    read_kwargs = [{"low_memory": False}, {"header": None, "low_memory": False}]

    for kwargs in read_kwargs:
        try:
            attempts.append(_normalize_columns(pd.read_csv(path, **kwargs)))
        except Exception:
            continue

    best_parsed: Optional[pd.DataFrame] = None

    for df in attempts:
        url_col = _infer_url_column(df, default_label)
        if url_col is None:
            continue

        labels = _extract_label_series(df, default_label)
        urls = df[url_col].map(lambda value: _coerce_url(value, default_label))
        parsed = pd.DataFrame({"url": urls, "label": labels})
        parsed = parsed.dropna(subset=["url"]).drop_duplicates(subset=["url"])
        if best_parsed is None or len(parsed) > len(best_parsed):
            best_parsed = parsed

    if best_parsed is not None and not best_parsed.empty:
        return best_parsed

    raise ValueError(f"Could not parse usable URL data from {path}")


def balance_dataset(df: pd.DataFrame) -> pd.DataFrame:
    """Downsample each class to the minority count for balanced training."""
    counts = df["label"].value_counts()
    if len(counts) < 2:
        raise ValueError("Training requires both phishing and legitimate samples.")

    sample_size = int(counts.min())
    sampled_groups = [
        group.sample(n=sample_size, random_state=42)
        for _, group in df.groupby("label")
    ]
    balanced = pd.concat(sampled_groups, ignore_index=True)
    balanced = balanced.sample(frac=1, random_state=42).reset_index(drop=True)
    print(
        f"✅  Balanced dataset: {len(balanced)} URLs "
        f"({sample_size} phishing, {sample_size} legit)"
    )
    return balanced


def load_dataset(phishing_path: Optional[Path], legit_path: Optional[Path]) -> pd.DataFrame:
    """Load and merge phishing + legitimate URL CSVs."""
    resolved_phishing = resolve_dataset_path(phishing_path, PHISHING_CANDIDATES, SAMPLE_PHISHING)
    resolved_legit = resolve_dataset_path(legit_path, LEGIT_CANDIDATES, SAMPLE_LEGIT)

    if resolved_phishing is None or resolved_legit is None:
        raise FileNotFoundError(
            "No usable datasets found. Add files under data/raw/ or keep data/sample/ populated."
        )

    print(f"📥  Phishing dataset:   {resolved_phishing}")
    print(f"📥  Legitimate dataset: {resolved_legit}")

    dfs = []
    for path, label in [(resolved_phishing, 1), (resolved_legit, 0)]:
        if not path.exists():
            print(f"⚠  File not found: {path} — skipping.")
            continue
        dfs.append(read_url_dataset(path, label))

    if not dfs:
        raise FileNotFoundError("No dataset files found. Provide phishing and legit URL CSVs.")

    combined = pd.concat(dfs, ignore_index=True)
    combined = combined.dropna(subset=["url"])
    combined = combined.drop_duplicates(subset=["url"])
    combined = balance_dataset(combined)
    print(f"✅  Dataset loaded: {len(combined)} URLs "
          f"({combined['label'].sum()} phishing, "
          f"{(combined['label'] == 0).sum()} legit)")
    return combined


def build_feature_matrix(df: pd.DataFrame) -> tuple[pd.DataFrame, pd.Series]:
    """Extract features from all URLs."""
    print("⚙  Extracting features …")
    records = []
    for url in df["url"]:
        try:
            records.append(extract_features(str(url)))
        except Exception:
            records.append({col: 0 for col in FEATURE_COLUMNS})
    X = pd.DataFrame(records, columns=FEATURE_COLUMNS).fillna(0)
    y = df["label"].astype(int)
    return X, y


def evaluate(model, X_test, y_test, name: str) -> dict:
    y_pred = model.predict(X_test)
    try:
        y_prob = model.predict_proba(X_test)[:, 1]
        auc = round(roc_auc_score(y_test, y_prob), 4)
    except Exception:
        auc = None

    metrics = {
        "model": name,
        "accuracy":  round(accuracy_score(y_test, y_pred), 4),
        "precision": round(precision_score(y_test, y_pred, zero_division=0), 4),
        "recall":    round(recall_score(y_test, y_pred, zero_division=0), 4),
        "f1":        round(f1_score(y_test, y_pred, zero_division=0), 4),
        "roc_auc":   auc,
        "confusion_matrix": confusion_matrix(y_test, y_pred).tolist(),
    }
    print(f"\n── {name} ──────────────────────────")
    print(classification_report(y_test, y_pred, target_names=["Legitimate", "Phishing"]))
    return metrics


def train(
    phishing_path: Optional[Path],
    legit_path: Optional[Path],
    output_dir: Path,
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)

    df = load_dataset(phishing_path, legit_path)
    X, y = build_feature_matrix(df)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, stratify=y, random_state=42
    )
    print(f"✅  Train: {len(X_train)}  Test: {len(X_test)}")

    candidates: dict[str, Pipeline] = {
        "LogisticRegression": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=42)),
        ]),
        "RandomForest": Pipeline([
            ("clf", RandomForestClassifier(
                n_estimators=200, class_weight="balanced",
                n_jobs=-1, random_state=42,
            )),
        ]),
    }
    if _XGB:
        scale_pos = int((y_train == 0).sum()) / max(int((y_train == 1).sum()), 1)
        candidates["XGBoost"] = Pipeline([
            ("clf", XGBClassifier(
                n_estimators=300, max_depth=6, learning_rate=0.1,
                scale_pos_weight=scale_pos, use_label_encoder=False,
                eval_metric="logloss", random_state=42,
            )),
        ])

    all_metrics = []
    best_model = None
    best_f1 = -1.0
    best_name = ""

    for name, pipeline in candidates.items():
        print(f"\n🏋  Training {name} …")
        t0 = time.time()
        pipeline.fit(X_train, y_train)
        elapsed = round(time.time() - t0, 2)
        print(f"   Done in {elapsed}s")

        m = evaluate(pipeline, X_test, y_test, name)
        m["training_time_s"] = elapsed
        all_metrics.append(m)

        if m["f1"] > best_f1:
            best_f1 = m["f1"]
            best_model = pipeline
            best_name = name

    print(f"\n🏆  Best model: {best_name}  (F1={best_f1})")

    # ── Save model artifact ───────────────────────────────────────────────────
    model_path = output_dir / "phishguard_model.joblib"
    joblib.dump(best_model, model_path)
    print(f"💾  Model saved → {model_path}")

    # ── Save feature columns ──────────────────────────────────────────────────
    col_path = output_dir / "feature_columns.json"
    with open(col_path, "w") as f:
        json.dump(FEATURE_COLUMNS, f, indent=2)
    print(f"💾  Feature columns → {col_path}")

    # ── Save metrics ──────────────────────────────────────────────────────────
    best_m = next(m for m in all_metrics if m["model"] == best_name)
    final_metrics = {
        "accuracy":          best_m["accuracy"],
        "precision":         best_m["precision"],
        "recall":            best_m["recall"],
        "f1":                best_m["f1"],
        "roc_auc":           best_m["roc_auc"],
        "confusion_matrix":  best_m["confusion_matrix"],
        "training_samples":  len(X_train),
        "test_samples":      len(X_test),
        "model_type":        best_name,
        "all_models":        all_metrics,
        "created_at":        datetime.now(timezone.utc).isoformat(),
    }
    metrics_path = output_dir / "metrics.json"
    with open(metrics_path, "w") as f:
        json.dump(final_metrics, f, indent=2)
    print(f"💾  Metrics → {metrics_path}")

    # ── Model card ────────────────────────────────────────────────────────────
    card_path = output_dir / "model_card.md"
    card = f"""# PhishGuard Model Card

**Model type:** {best_name}
**Created:** {final_metrics['created_at']}
**Training samples:** {final_metrics['training_samples']}
**Test samples:** {final_metrics['test_samples']}

## Evaluation Metrics (held-out test set)

| Metric    | Value |
|-----------|-------|
| Accuracy  | {final_metrics['accuracy']} |
| Precision | {final_metrics['precision']} |
| Recall    | {final_metrics['recall']} |
| F1        | {final_metrics['f1']} |
| ROC-AUC   | {final_metrics['roc_auc']} |

## Features
{len(FEATURE_COLUMNS)} lexical URL features. See `feature_columns.json`.

## Intended Use
Defensive phishing detection only. Not suitable for adversarial red-teaming
or generating phishing content.

## Limitations
- Lexical features only; does not analyze page content.
- Performance depends on dataset quality and recency.
- May miss novel evasion techniques.
"""
    card_path.write_text(card)
    print(f"💾  Model card → {card_path}")
    print("\n✅  Training complete.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train PhishGuard ML model")
    parser.add_argument("--phishing", type=Path, default=None)
    parser.add_argument("--legit", type=Path, default=None)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    train(args.phishing, args.legit, args.output)

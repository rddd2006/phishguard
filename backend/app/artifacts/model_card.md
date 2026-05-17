# PhishGuard Model Card

**Model type:** XGBoost
**Created:** 2026-05-17T15:53:43.339069+00:00
**Training samples:** 96283
**Test samples:** 24071

## Evaluation Metrics (held-out test set)

| Metric    | Value |
|-----------|-------|
| Accuracy  | 0.9708 |
| Precision | 0.969 |
| Recall    | 0.9727 |
| F1        | 0.9708 |
| ROC-AUC   | 0.9962 |

## Features
34 lexical URL features. See `feature_columns.json`.

## Intended Use
Defensive phishing detection only. Not suitable for adversarial red-teaming
or generating phishing content.

## Limitations
- Lexical features only; does not analyze page content.
- Performance depends on dataset quality and recency.
- May miss novel evasion techniques.

"""
Score a new extension (unpacked folder, .crx or .zip) - the SOC triage entry point.

    python -m src.predict path/to/extension_or.crx
"""
from __future__ import annotations

import argparse
import json
import os

import joblib
import numpy as np
import pandas as pd

from .config import MODELS_DIR
from .feature_extraction import extract
from .signatures import signature_hit

try:
    import shap
    HAS_SHAP = True
except ImportError:
    HAS_SHAP = False


def top_reasons(bundle, x: pd.DataFrame, k=5):
    model = bundle["model"]
    if HAS_SHAP and not hasattr(model, "steps"):
        sv = shap.TreeExplainer(model)(x)
        vals = sv.values[0] if sv.values.ndim == 2 else sv.values[0, :, 1]
    else:  # fallback: how far each feature sits above a typical benign extension (z-score)
        mu = pd.Series(bundle["benign_mean"])[x.columns].values
        sd = pd.Series(bundle["benign_std"])[x.columns].values
        vals = (x.values[0].astype(float) - mu) / sd
    order = np.argsort(-vals)[:k]
    return [{"feature": x.columns[i], "value": float(x.iloc[0, i]), "contribution": round(float(vals[i]), 4)}
            for i in order if vals[i] > 0]


def score(path: str) -> dict:
    bundle = joblib.load(MODELS_DIR / "best_model.joblib")
    feats = extract(path)
    x = pd.DataFrame([feats]).reindex(columns=bundle["features"], fill_value=0)
    p = float(bundle["model"].predict_proba(x)[:, 1][0])
    sig, sig_reason = signature_hit(path) if os.path.isdir(path) else (False, "")
    verdict = "MALICIOUS" if (p >= bundle["threshold"] or sig) else "BENIGN"
    return {"extension": path, "verdict": verdict, "ml_probability": round(p, 4),
            "threshold": round(bundle["threshold"], 4), "signature_hit": sig,
            "signature_reason": sig_reason, "top_reasons": top_reasons(bundle, x)}


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Classify a browser extension")
    ap.add_argument("path")
    print(json.dumps(score(ap.parse_args().path), indent=2))

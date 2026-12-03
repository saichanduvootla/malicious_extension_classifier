"""
Benchmark LR / RF / XGBoost with stratified K-fold CV, pick the best model,
tune its decision threshold on out-of-fold predictions, evaluate once on a
held-out test set, and compare against the signature baseline.
"""
from __future__ import annotations

import json

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.base import clone
from sklearn.metrics import (ConfusionMatrixDisplay, PrecisionRecallDisplay, RocCurveDisplay,
                             average_precision_score, classification_report, confusion_matrix,
                             f1_score, precision_recall_curve, precision_score, recall_score,
                             roc_auc_score)
from sklearn.model_selection import StratifiedKFold, cross_val_predict, cross_validate, train_test_split

from .config import (FEATURES_CSV, MODELS_DIR, N_SPLITS, RANDOM_STATE, RAW_DIR, REPORTS_DIR,
                     TEST_SIZE)
from .models import get_models
from .signatures import signature_hit

SCORING = {"roc_auc": "roc_auc", "pr_auc": "average_precision", "f1": "f1",
           "precision": "precision", "recall": "recall"}


def load_data():
    df = pd.read_csv(FEATURES_CSV)
    X = df.drop(columns=["extension_id", "label"])
    y = df["label"].astype(int)
    return df, X, y


def benchmark(models, X_train, y_train, cv):
    rows = []
    for name, model in models.items():
        res = cross_validate(model, X_train, y_train, cv=cv, scoring=SCORING, n_jobs=-1)
        row = {"model": name}
        for k in SCORING:
            row[f"{k}_mean"] = res[f"test_{k}"].mean()
            row[f"{k}_std"] = res[f"test_{k}"].std()
        rows.append(row)
        print(f"  {name:<20} ROC-AUC {row['roc_auc_mean']:.3f}±{row['roc_auc_std']:.3f} | "
              f"PR-AUC {row['pr_auc_mean']:.3f} | F1 {row['f1_mean']:.3f} | Recall {row['recall_mean']:.3f}")
    cv_df = pd.DataFrame(rows).sort_values("pr_auc_mean", ascending=False)
    cv_df.to_csv(REPORTS_DIR / "cv_results.csv", index=False)

    ax = cv_df.set_index("model")[["roc_auc_mean", "pr_auc_mean", "f1_mean", "recall_mean"]].plot.bar(
        yerr=cv_df.set_index("model")[["roc_auc_std", "pr_auc_std", "f1_std", "recall_std"]].values.T,
        figsize=(9, 5), rot=0, capsize=3)
    ax.set_ylim(0.5, 1.0); ax.set_title(f"{N_SPLITS}-fold stratified CV (mean ± std)"); ax.grid(axis="y", alpha=.3)
    plt.tight_layout(); plt.savefig(REPORTS_DIR / "cv_benchmark.png", dpi=150); plt.close()
    return cv_df


def tune_threshold(model, X_train, y_train, cv):
    """Pick the threshold that maximises F1 on out-of-fold probabilities (no test leakage)."""
    oof = cross_val_predict(model, X_train, y_train, cv=cv, method="predict_proba", n_jobs=-1)[:, 1]
    p, r, t = precision_recall_curve(y_train, oof)
    f1 = 2 * p * r / np.clip(p + r, 1e-9, None)
    best = int(np.argmax(f1[:-1]))
    return float(t[best])


def evaluate(models_fitted, best_name, threshold, X_test, y_test):
    best = models_fitted[best_name]
    proba = best.predict_proba(X_test)[:, 1]
    pred = (proba >= threshold).astype(int)
    metrics = {
        "model": best_name, "threshold": threshold,
        "roc_auc": roc_auc_score(y_test, proba), "pr_auc": average_precision_score(y_test, proba),
        "f1": f1_score(y_test, pred), "precision": precision_score(y_test, pred),
        "recall": recall_score(y_test, pred),
        "false_positive_rate": float(((pred == 1) & (y_test == 0)).sum() / (y_test == 0).sum()),
        "confusion_matrix": confusion_matrix(y_test, pred).tolist(),
    }
    print(classification_report(y_test, pred, target_names=["benign", "malicious"], digits=3))

    ConfusionMatrixDisplay(confusion_matrix(y_test, pred), display_labels=["benign", "malicious"]).plot(cmap="Blues")
    plt.title(f"{best_name} – test set (threshold {threshold:.2f})"); plt.tight_layout()
    plt.savefig(REPORTS_DIR / "confusion_matrix.png", dpi=150); plt.close()

    fig, axes = plt.subplots(1, 2, figsize=(12, 5))
    for name, m in models_fitted.items():
        RocCurveDisplay.from_estimator(m, X_test, y_test, name=name, ax=axes[0])
        PrecisionRecallDisplay.from_estimator(m, X_test, y_test, name=name, ax=axes[1])
    axes[0].set_title("ROC – held-out test"); axes[1].set_title("Precision-Recall – held-out test")
    plt.tight_layout(); plt.savefig(REPORTS_DIR / "roc_pr_curves.png", dpi=150); plt.close()
    return metrics, proba, pred


def compare_with_signatures(ids_test, y_test, ml_pred):
    sig = np.array([signature_hit(RAW_DIR / i)[0] for i in ids_test]).astype(int)
    y = y_test.values
    mal = y == 1
    combined = np.maximum(sig, ml_pred)
    out = {
        "signature_recall": float(sig[mal].mean()),
        "ml_recall": float(ml_pred[mal].mean()),
        "combined_recall": float(combined[mal].mean()),
        "signature_fpr": float(sig[~mal].mean()),
        "combined_fpr": float(combined[~mal].mean()),
        "malicious_caught_only_by_ml": int(((ml_pred == 1) & (sig == 0) & mal).sum()),
        "malicious_caught_only_by_signatures": int(((ml_pred == 0) & (sig == 1) & mal).sum()),
        "malicious_in_test": int(mal.sum()),
    }
    labels = ["Signatures only", "ML only", "Signatures + ML"]
    vals = [out["signature_recall"], out["ml_recall"], out["combined_recall"]]
    plt.figure(figsize=(7, 4)); bars = plt.bar(labels, vals, color=["#9aa5b1", "#3b82f6", "#16a34a"])
    for b, v in zip(bars, vals):
        plt.text(b.get_x() + b.get_width() / 2, v + .01, f"{v:.1%}", ha="center")
    plt.ylim(0, 1.08); plt.ylabel("Recall on malicious extensions"); plt.title("Detection coverage – test set")
    plt.tight_layout(); plt.savefig(REPORTS_DIR / "signature_vs_ml.png", dpi=150); plt.close()
    return out


def main():
    REPORTS_DIR.mkdir(exist_ok=True); MODELS_DIR.mkdir(exist_ok=True)
    df, X, y = load_data()
    X_train, X_test, y_train, y_test, id_train, id_test = train_test_split(
        X, y, df["extension_id"], test_size=TEST_SIZE, stratify=y, random_state=RANDOM_STATE)
    print(f"Train {len(X_train)} | Test {len(X_test)} | malicious rate {y.mean():.1%}")

    cv = StratifiedKFold(n_splits=N_SPLITS, shuffle=True, random_state=RANDOM_STATE)
    models = get_models(pos_weight=float((y_train == 0).sum() / (y_train == 1).sum()))

    print("\n[1] Cross-validated benchmark")
    cv_df = benchmark(models, X_train, y_train, cv)
    best_name = cv_df.iloc[0]["model"]
    print(f"  -> best by PR-AUC: {best_name}")

    print("\n[2] Threshold tuning on out-of-fold predictions")
    threshold = tune_threshold(clone(models[best_name]), X_train, y_train, cv)
    print(f"  -> threshold = {threshold:.3f}")

    print("\n[3] Fit on full training set, evaluate once on held-out test")
    fitted = {n: clone(m).fit(X_train, y_train) for n, m in models.items()}
    metrics, proba, pred = evaluate(fitted, best_name, threshold, X_test, y_test)

    print("[4] Signature baseline vs ML")
    sig = compare_with_signatures(id_test, y_test, pred)
    for k, v in sig.items():
        print(f"  {k:<38} {v:.3f}" if isinstance(v, float) else f"  {k:<38} {v}")

    metrics["signature_comparison"] = sig
    (REPORTS_DIR / "test_metrics.json").write_text(json.dumps(metrics, indent=2))
    joblib.dump({"model": fitted[best_name], "model_name": best_name, "threshold": threshold,
                 "features": list(X.columns),
                 "benign_mean": X_train[y_train == 0].mean().to_dict(),
                 "benign_std": X_train[y_train == 0].std().replace(0, 1).to_dict()}, MODELS_DIR / "best_model.joblib")
    X_train.assign(label=y_train.values).to_csv(REPORTS_DIR / "_train_split.csv", index=False)
    X_test.assign(label=y_test.values, extension_id=id_test.values).to_csv(REPORTS_DIR / "_test_split.csv", index=False)
    print(f"\nSaved model -> {MODELS_DIR / 'best_model.joblib'}")


if __name__ == "__main__":
    main()

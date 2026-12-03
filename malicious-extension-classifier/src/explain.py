"""
Model explainability with SHAP.

- Global: mean |SHAP| bar chart + beeswarm (direction of each feature's effect)
- Local : waterfall plot for one detected malicious extension (what an analyst sees)
Falls back to permutation importance if shap is not installed.
"""
from __future__ import annotations

import joblib
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from sklearn.inspection import permutation_importance

from .config import MODELS_DIR, RANDOM_STATE, REPORTS_DIR

try:
    import shap
    HAS_SHAP = True
except ImportError:
    HAS_SHAP = False


def _final_estimator(model):
    return model.steps[-1][1] if hasattr(model, "steps") else model


def shap_explain(bundle, X_train, X_test, test_ids):
    model, feats = bundle["model"], bundle["features"]
    est = _final_estimator(model)
    if hasattr(model, "steps"):                        # Logistic Regression pipeline
        scaler = model.steps[0][1]
        explainer = shap.LinearExplainer(est, scaler.transform(X_train))
        sv = explainer(scaler.transform(X_test))
        sv.data = X_test.values
    else:                                              # tree models
        explainer = shap.TreeExplainer(est)
        sv = explainer(X_test)
    if sv.values.ndim == 3:                            # RF returns one slice per class
        sv = sv[:, :, 1]
    sv.feature_names = feats

    shap.plots.bar(sv, max_display=15, show=False)
    plt.title("Global feature importance (mean |SHAP|)"); plt.tight_layout()
    plt.savefig(REPORTS_DIR / "shap_importance_bar.png", dpi=150, bbox_inches="tight"); plt.close()

    shap.plots.beeswarm(sv, max_display=15, show=False)
    plt.title("SHAP beeswarm – red = high feature value"); plt.tight_layout()
    plt.savefig(REPORTS_DIR / "shap_beeswarm.png", dpi=150, bbox_inches="tight"); plt.close()

    proba = model.predict_proba(X_test)[:, 1]
    idx = int(np.argmax(proba))
    shap.plots.waterfall(sv[idx], max_display=12, show=False)
    plt.title(f"Why {test_ids[idx]} was flagged (p={proba[idx]:.2f})"); plt.tight_layout()
    plt.savefig(REPORTS_DIR / "shap_waterfall_example.png", dpi=150, bbox_inches="tight"); plt.close()

    imp = pd.DataFrame({"feature": feats, "mean_abs_shap": np.abs(sv.values).mean(0)})
    return imp.sort_values("mean_abs_shap", ascending=False)


def permutation_explain(bundle, X_test, y_test):
    print("  [warn] shap not installed - using permutation importance instead")
    r = permutation_importance(bundle["model"], X_test, y_test, scoring="average_precision",
                               n_repeats=10, random_state=RANDOM_STATE, n_jobs=-1)
    imp = pd.DataFrame({"feature": bundle["features"], "mean_abs_shap": r.importances_mean})
    imp = imp.sort_values("mean_abs_shap", ascending=False)
    top = imp.head(15)[::-1]
    plt.figure(figsize=(8, 6)); plt.barh(top.feature, top.mean_abs_shap, color="#3b82f6")
    plt.xlabel("Drop in PR-AUC when shuffled"); plt.title("Permutation feature importance (test set)")
    plt.tight_layout(); plt.savefig(REPORTS_DIR / "shap_importance_bar.png", dpi=150); plt.close()
    return imp


def feature_family_share(imp: pd.DataFrame) -> pd.Series:
    def fam(f):
        if f.startswith(("perm_", "cs_", "csp_", "mv3", "externally", "web_accessible",
                         "offstore", "overrides")):
            return "Manifest permissions"
        if f.startswith("net_") or f == "combo_cookies_and_network":
            return "Network behaviour"
        return "API calls / code"
    share = imp.assign(family=imp.feature.map(fam)).groupby("family").mean_abs_shap.sum()
    return (share / share.sum()).sort_values(ascending=False)


def main():
    bundle = joblib.load(MODELS_DIR / "best_model.joblib")
    train = pd.read_csv(REPORTS_DIR / "_train_split.csv")
    test = pd.read_csv(REPORTS_DIR / "_test_split.csv")
    feats = bundle["features"]
    X_train, X_test, y_test = train[feats], test[feats], test["label"]

    imp = (shap_explain(bundle, X_train, X_test, test["extension_id"].tolist())
           if HAS_SHAP else permutation_explain(bundle, X_test, y_test))
    imp.to_csv(REPORTS_DIR / "feature_importance.csv", index=False)
    print("  Top 10 features:")
    for _, r in imp.head(10).iterrows():
        print(f"    {r.feature:<30} {r.mean_abs_shap:.4f}")
    share = feature_family_share(imp)
    share.to_csv(REPORTS_DIR / "feature_family_share.csv")
    print("  Importance share by feature family:")
    for k, v in share.items():
        print(f"    {k:<25} {v:.1%}")


if __name__ == "__main__":
    main()

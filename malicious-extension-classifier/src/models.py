"""Model zoo: Logistic Regression, Random Forest, XGBoost."""
from __future__ import annotations

from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from .config import RANDOM_STATE

try:
    from xgboost import XGBClassifier
    HAS_XGB = True
except ImportError:                       # keeps the pipeline runnable without xgboost
    from sklearn.ensemble import HistGradientBoostingClassifier
    HAS_XGB = False


def get_models(pos_weight: float) -> dict:
    """pos_weight = n_negative / n_positive, used to handle class imbalance."""
    models = {
        "LogisticRegression": make_pipeline(
            StandardScaler(),
            LogisticRegression(max_iter=5000, class_weight="balanced", C=0.5, random_state=RANDOM_STATE)),
        "RandomForest": RandomForestClassifier(
            n_estimators=400, min_samples_leaf=2, class_weight="balanced_subsample",
            n_jobs=-1, random_state=RANDOM_STATE),
    }
    if HAS_XGB:
        models["XGBoost"] = XGBClassifier(
            n_estimators=400, max_depth=5, learning_rate=0.05, subsample=0.9,
            colsample_bytree=0.8, scale_pos_weight=pos_weight, eval_metric="logloss",
            tree_method="hist", n_jobs=-1, random_state=RANDOM_STATE)
    else:
        print("  [warn] xgboost not installed - using sklearn HistGradientBoosting as the boosted model")
        models["XGBoost"] = HistGradientBoostingClassifier(
            max_iter=400, learning_rate=0.05, max_depth=5, class_weight="balanced",
            random_state=RANDOM_STATE)
    return models

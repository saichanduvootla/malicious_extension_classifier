# ML-Based Malicious Browser Extension Classifier

**Stack:** Python · scikit-learn · XGBoost · pandas · SHAP · matplotlib

This project statically analyzes browser extensions (Chrome or Edge, Manifest V2 or V3). It engineers features from
**manifest permissions**, **JavaScript API call patterns** and **network fetch behavior**. It benchmarks
**Logistic Regression, Random Forest and XGBoost** with **stratified K-fold cross-validation**, explains verdicts
with **SHAP**, and measures how much the model adds on top of a **signature-based (IOC) detector**, as a SOC
would use it.

```
 extension (.crx / .zip / folder)
          │
          ▼
 ┌──────────────────────┐   ┌──────────────────────┐   ┌────────────────────────┐
 │ feature_extraction   │──▶│ train (LR / RF / XGB │──▶│ explain (SHAP global + │
 │ 81 static features   │   │ stratified 5-fold CV,│   │ per-extension reasons) │
 │ manifest | API | net │   │ threshold tuning,    │   └────────────────────────┘
 └──────────────────────┘   │ held-out test,       │               │
                            │ vs. signature rules) │               ▼
                            └──────────────────────┘   predict.py → SOC triage JSON
```

## Project structure

```
malicious-extension-classifier/
├── run_pipeline.py            # one command, end to end
├── requirements.txt
├── src/
│   ├── config.py              # paths, permission list, regex patterns
│   ├── generate_dataset.py    # synthetic labeled corpus of real manifest.json + JS files
│   ├── feature_extraction.py  # .crx/.zip/folder → feature vector
│   ├── signatures.py          # IOC / string-signature baseline detector
│   ├── models.py              # LR, RF, XGBoost definitions (class-imbalance aware)
│   ├── train.py               # CV benchmark, threshold tuning, test eval, signature comparison
│   ├── explain.py             # SHAP bar, beeswarm, waterfall, feature-family share
│   └── predict.py             # score one extension → verdict + top reasons
├── data/                      # generated or your own extensions + labels.csv
├── models/                    # best_model.joblib
└── reports/                   # metrics, charts (sample_run/ = reference output)
```

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python run_pipeline.py                                  # generate → extract → train → explain
python -m src.predict data/raw_extensions/ext_01500     # triage a single extension
python -m src.predict suspicious.crx                    # works on .crx/.zip too
```

## Pipeline in detail

### 1. Dataset
`generate_dataset.py` writes **2,000 unpacked extensions** (about 30% malicious), each with a real `manifest.json`,
`background.js` and `content.js`. The corpus contains seven benign archetypes (ad blocker, translator, theme, notes,
password manager, developer tool, shopping) and seven malicious families (cookie stealer, ad injector, search hijacker,
keylogger, history spy, crypto miner, minimal dropper).
To keep the task realistic, **the classes overlap on purpose**. Ad blockers and password managers legitimately request
`<all_urls>` and `webRequest`, some benign bundles use `new Function` or base64 blobs, and the "minimal dropper" asks for
almost no permissions. **About 3% label noise** is also injected.

**Using real data:** put one unpacked folder (or `.crx`) per extension in `data/raw_extensions/`. Then create
`data/labels.csv` with the columns `extension_id,label` (1 = malicious) and run `python run_pipeline.py --skip-generate`.
Good sources are academic malicious-extension corpora and extensions removed from the Chrome Web Store, labeled with
VirusTotal or threat-intelligence verdicts, plus popular store extensions as the benign class.

### 2. Feature engineering (81 features)
| Family | Examples |
|---|---|
| **Manifest permissions** | 26 sensitive permission flags (`cookies`, `webRequestBlocking`, `management`, `nativeMessaging`, `debugger`…), permission count, `<all_urls>`, wildcard hosts, content scripts on all URLs, `document_start`, `all_frames`, `unsafe-eval` in the CSP, off-store `update_url`, search or new-tab overrides |
| **API call patterns** | `chrome.cookies.getAll`, `tabs/scripting.executeScript`, `webRequest` listeners, `chrome.history`, `chrome.management`, `eval`, `new Function`, `atob`, `document.cookie`, key listeners, form-input scraping, `innerHTML` injection, `WebAssembly.instantiate` |
| **Network fetch behavior** | `fetch`, XHR, WebSocket, `sendBeacon`, image beacons, POST calls, unique external domains, IP-literal URLs, suspicious TLDs, plain-HTTP calls |
| **Obfuscation / interactions** | JS entropy, average line length, long base64 blobs, `\x` hex escapes, *cookies + network*, *all_urls + executeScript*, an obfuscation score |

### 3. Model benchmarking
* An **80/20 stratified split** gives a held-out test set that is touched only once.
* **Stratified 5-fold CV** on the training set compares ROC-AUC, PR-AUC, F1, precision and recall (mean ± std).
* Class imbalance is handled with `class_weight="balanced"` for LR and RF and `scale_pos_weight` for XGBoost.
* The best model is chosen by **PR-AUC**, the right metric when positives are the minority.
* The **decision threshold** is tuned to maximize F1 on *out-of-fold* predictions, so no test data leaks into the choice.

### 4. Explainability (SHAP)
* `shap_importance_bar.png`: global mean |SHAP|
* `shap_beeswarm.png`: direction of each feature's effect (for example, a high `js_eval` count pushes toward malicious)
* `shap_waterfall_example.png`: why one specific extension was flagged, which is what an analyst would see
* `feature_family_share.csv`: how much of the decision comes from manifest, API and network features

### 5. Signature baseline vs ML
`signatures.py` mimics a SOC's IOC and string rules. It only knows part of the bad infrastructure, as real
threat intelligence does. `train.py` reports the recall of signatures alone, ML alone and both combined, and it counts
**the malicious extensions that only the ML model caught**.

## Reference results (`reports/sample_run/`)

| Model (5-fold CV) | ROC-AUC | PR-AUC | F1 | Recall |
|---|---|---|---|---|
| Logistic Regression | 0.949 ± 0.013 | 0.917 | 0.937 | 0.922 |
| Random Forest | 0.952 ± 0.012 | 0.924 | 0.937 | 0.922 |
| Gradient boosting* | 0.953 ± 0.011 | 0.910 | 0.931 | 0.916 |

Held-out test (Random Forest, threshold 0.66): **malicious precision 0.966, recall 0.919, F1 0.942, FPR 1.4%**.
Signatures alone caught **55.6%** of malicious test extensions. The ML model caught **91.9%**, including
**45 of 124 that the signatures missed**.

\*The reference run was produced in an environment without `xgboost` or `shap` installed. The code automatically
fell back to scikit-learn's `HistGradientBoostingClassifier` and to permutation importance. With
`requirements.txt` installed you get true XGBoost and SHAP plots. Numbers will differ slightly, and they will differ a lot on real data.

## Talking points for interviews
* **Why PR-AUC over accuracy?** Malicious extensions are the minority, and missing one costs far more than a false alarm.
* **Why stratified CV and a tuned threshold?** They give stable estimates for imbalanced classes, and the operating point is set without peeking at the test set.
* **Why LR as a baseline?** It is interpretable and fast. If a tree model barely beats it, the signal is mostly linear.
* **Why SHAP?** SOC analysts need a reason, not just a score. Per-extension waterfalls turn a probability into a triage note.
* **How does this augment signatures?** Signatures are precise but brittle: new domains and repacked code evade them. Behavioral features generalize to unseen infrastructure, and running both is the deployment pattern.
* **Limitations:** static analysis only (no dynamic sandboxing), regex-based API detection can be evaded by heavy obfuscation, and the synthetic data overstates separability. Next steps: AST-based JS parsing, dynamic network capture, temporal validation on newer samples, and drift monitoring.

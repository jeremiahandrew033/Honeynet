"""Reproducible synthetic stress evaluation and offline labeled holdout evaluation.

No operational logs, IP addresses or credentials are required. External dataset
provenance is an operator assertion, not a verified ground-truth claim.
"""
import argparse
import csv
import hashlib
import io
import json
from pathlib import Path
import numpy as np
from sklearn.metrics import classification_report, confusion_matrix, balanced_accuracy_score
from src.ml.features import FEATURE_NAMES
from src.ml.synthetic_data import VALID_LABELS

MIN_SCORE = 0.60
MIN_MARGIN = 0.15
MAX_DATASET_BYTES = 16 * 1024 * 1024
MAX_ROWS = 50000

# Hand-authored behavior families, independent of the training generator.
# Intent labels are scenario assumptions, not measured attacker intent.
SCENARIOS = (
    ("routine_probe", "BENIGN", [2, 1, 0, 0, 0, 0, 0, 0]),
    ("routine_authenticated", "BENIGN", [60, 1, 1, 3, 0, 0, 0, 1]),
    ("repeated_mistyped_login", "BENIGN", [18, 5, 0, 0, 0, 0, 0, 0]),
    ("slow_recon", "SUSPICIOUS", [240, 1, 1, 2, 0, 0, 0, 1]),
    ("credential_probing", "SUSPICIOUS", [8, 9, 0, 0, 0, 0, 1, 0]),
    ("ambiguous_root_probe", "SUSPICIOUS", [3, 1, 0, 0, 0, 0, 1, 0]),
    ("download_attempt", "MALICIOUS", [14, 1, 1, 2, 1, 0, 0, 0]),
    ("tool_indicator", "MALICIOUS", [42, 2, 1, 5, 0, 1, 1, 0]),
    ("long_interactive", "MALICIOUS", [330, 4, 1, 22, 3, 1, 1, 1]),
)


def review_required(scores, features=None, bounds=None):
    values = np.sort(np.asarray(scores, dtype=float))
    reasons = []
    if not len(values) or not np.isfinite(values).all():
        return ["invalid_scores"]
    if values[-1] < MIN_SCORE:
        reasons.append("low_model_score")
    if len(values) > 1 and values[-1] - values[-2] < MIN_MARGIN:
        reasons.append("small_class_margin")
    if features is not None and bounds is not None:
        if any(v < pair[0] or v > pair[1] for v, pair in zip(features, bounds)):
            reasons.append("outside_training_range")
    return reasons


def rule_baseline(X):
    """Fixed heuristic comparator, not the configurable SOC alert policy."""
    result = []
    for x in X:
        if x[4] > 0 or x[5] > 0:
            result.append("MALICIOUS")
        elif x[1] >= 5 or x[6] > 0 or x[7] > 0 or x[3] > 0:
            result.append("SUSPICIOUS")
        else:
            result.append("BENIGN")
    return np.asarray(result)


def evaluate_holdout(model, X, y, *, kind):
    X, y = np.asarray(X, dtype=float), np.asarray(y)
    predictions = model.predict(X)
    scores = model.predict_proba(X)
    bounds = getattr(model, "honeynet_training_bounds_", None)
    accepted = np.asarray([not review_required(s, x, bounds) for s,x in zip(scores,X)],dtype=bool)
    def metrics(pred):
        report = classification_report(y,pred,labels=list(VALID_LABELS),output_dict=True,zero_division=0)
        return {"macro_f1":float(report["macro avg"]["f1-score"]),
                "balanced_accuracy":float(balanced_accuracy_score(y,pred)),
                "per_class":{k:report[k] for k in VALID_LABELS},
                "confusion_matrix":confusion_matrix(y,pred,labels=list(VALID_LABELS)).tolist()}
    return {"kind":kind,"samples":len(y),"labels":list(VALID_LABELS),
            "model":metrics(predictions),"rule_baseline":metrics(rule_baseline(X)),
            "review_required":int((~accepted).sum()),"coverage":float(accepted.mean()),
            "accepted_accuracy":float((predictions[accepted]==y[accepted]).mean()) if accepted.any() else None,
            "real_world_validated":False}


def scenario_benchmark(model):
    X = np.asarray([s[2] for s in SCENARIOS],dtype=float)
    y = np.asarray([s[1] for s in SCENARIOS])
    return evaluate_holdout(model,X,y,kind="HAND_AUTHORED_SYNTHETIC_SCENARIOS")


def read_holdout(path):
    """Strict feature-only CSV; reject malformed rows and duplicate examples."""
    with Path(path).open("rb") as handle:
        raw = handle.read(MAX_DATASET_BYTES + 1)
    if len(raw) > MAX_DATASET_BYTES:
        raise ValueError("Dataset exceeds size limit.")
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
    if reader.fieldnames != [*FEATURE_NAMES,"label"]:
        raise ValueError("Expected exact feature-only CSV header followed by label.")
    X, y, seen = [], [], set()
    for row in reader:
        if len(X) >= MAX_ROWS or None in row or any(v is None for v in row.values()):
            raise ValueError("Malformed or oversized dataset.")
        x = tuple(float(row[name]) for name in FEATURE_NAMES)
        label = row["label"]
        if label not in VALID_LABELS or any(not np.isfinite(v) or v<0 or v>1e9 for v in x):
            raise ValueError("Invalid feature or label.")
        if any(v != int(v) for v in x[1:]) or any(v not in (0,1) for v in x[5:]) or x[2]>x[1]:
            raise ValueError("Invalid feature counts or flags.")
        if x in seen:
            raise ValueError("Duplicate feature vector; deduplicate or review ambiguous labels before evaluation.")
        seen.add(x)
        X.append(x); y.append(label)
    if len(X)<30 or any(y.count(label)<5 for label in VALID_LABELS):
        raise ValueError("Need at least 30 unique rows and five examples per class.")
    return np.asarray(X,dtype=float),np.asarray(y),hashlib.sha256(raw).hexdigest()


def main():
    parser=argparse.ArgumentParser(description="Evaluate an already signed frozen model on a separately labeled feature-only holdout.")
    parser.add_argument("--csv",required=True,type=Path)
    parser.add_argument("--model",type=Path)
    parser.add_argument("--provenance",required=True,choices=["synthetic","controlled-lab","external"])
    args=parser.parse_args()
    from src.ml.classifier import load_model
    X,y,digest=read_holdout(args.csv)
    model=load_model(args.model)
    report=evaluate_holdout(model,X,y,kind="OPERATOR_SUPPLIED_HOLDOUT")
    report.update({"declared_provenance":args.provenance,"dataset_sha256":digest,
                   "disclaimer":"Operator-supplied labels and independence are unverified. No real-world accuracy claim. No model retraining or publication."})
    print(json.dumps(report,indent=2,allow_nan=False))


if __name__=="__main__":
    main()

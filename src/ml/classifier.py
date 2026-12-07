"""RandomForest session classifier for Intelligent Honeypot System.

Hyperparameters:
  - n_estimators = 100
  - max_depth = 8
  - class_weight = 'balanced'
  - random_state = 42

DISCLAIMER & LIMITATION:
Model predict_proba values represent tree vote ratios / uncalibrated heuristic scores,
NOT calibrated real-world probabilities of maliciousness.
"""

import json
import io
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Tuple, Union

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

from config import MODEL_PATH
from src.ml.features import FEATURE_NAMES, extract_features
from src.ml.synthetic_data import VALID_LABELS, generate_synthetic_sessions
from src.ml.artifact_security import publish_model, verified_model_bytes

logger = logging.getLogger("honeynet.ml")


def get_model_metadata_path(model_path: Path) -> Path:
    """Return corresponding JSON metadata path for the saved model."""
    return model_path.with_suffix(".json")


def build_classifier() -> RandomForestClassifier:
    """Instantiate the RandomForestClassifier with approved hyperparameters."""
    return RandomForestClassifier(
        n_estimators=100,
        max_depth=8,
        class_weight="balanced",
        random_state=42,
    )


def train_model(
    X_train: np.ndarray,
    y_train: np.ndarray,
    save_path: Optional[Union[str, Path]] = None,
) -> RandomForestClassifier:
    """Train RandomForestClassifier and optionally persist model and metadata."""
    clf = build_classifier()
    clf.fit(X_train, y_train)

    if save_path is not None:
        target_path = Path(save_path)
        target_path.parent.mkdir(parents=True, exist_ok=True)
        buffer = io.BytesIO()
        joblib.dump(clf, buffer)
        metadata = {
            "model_type": "RandomForestClassifier",
            "hyperparameters": {
                "n_estimators": 100,
                "max_depth": 8,
                "class_weight": "balanced",
                "random_state": 42,
            },
            "feature_names": list(FEATURE_NAMES),
            "classes": [str(c) for c in clf.classes_],
            "dataset_origin": "SYNTHETIC_BENCHMARK_ONLY",
            "calibration_note": "Scores from predict_proba are uncalibrated model decision scores, not true probabilities.",
        }
        publish_model(target_path, buffer.getvalue(), json.dumps(metadata, indent=2).encode("utf-8"))

    return clf


def evaluate_model(
    clf: RandomForestClassifier,
    X_test: np.ndarray,
    y_test: np.ndarray,
) -> Dict[str, Any]:
    """Evaluate classifier performance on test split and return benchmark report.

    Marks all output explicitly as SYNTHETIC BENCHMARK RESULTS.
    """
    y_pred = clf.predict(X_test)
    report_dict = classification_report(
        y_test,
        y_pred,
        labels=list(VALID_LABELS),
        output_dict=True,
        zero_division=0,
    )
    conf_matrix = confusion_matrix(
        y_test,
        y_pred,
        labels=list(VALID_LABELS),
    ).tolist()

    return {
        "benchmark_type": "SYNTHETIC_BENCHMARK_RESULTS",
        "real_world_evaluation": False,
        "disclaimer": (
            "Metrics reflect performance strictly on synthetic benchmark distributions. "
            "They must NOT be interpreted or presented as real-world detection efficacy."
        ),
        "classification_report": report_dict,
        "confusion_matrix": {
            "labels": list(VALID_LABELS),
            "matrix": conf_matrix,
        },
    }


def load_model(model_path: Optional[Union[str, Path]] = None) -> RandomForestClassifier:
    """Load persisted RandomForestClassifier from disk."""
    target_path = Path(model_path) if model_path is not None else MODEL_PATH
    if not target_path.exists():
        raise FileNotFoundError(f"Model file does not exist at {target_path}")

    artifact, _ = verified_model_bytes(target_path)
    clf = joblib.load(io.BytesIO(artifact))
    if not isinstance(clf, RandomForestClassifier):
        raise TypeError(f"Loaded object from {target_path} is not a RandomForestClassifier")
    return clf


def predict_session(
    session: Union[Mapping[str, Any], Any],
    model: Optional[RandomForestClassifier] = None,
    model_path: Optional[Union[str, Path]] = None,
) -> Dict[str, Any]:
    """Classify a session record using the exact 8 features in specified order.

    IMPORTANT: Scores returned in class_scores / confidence are uncalibrated
    random forest decision scores (tree vote proportions), not real-world probabilities.

    Returns:
        Dict[str, Any]:
          - predicted_label: "BENIGN", "SUSPICIOUS", or "MALICIOUS"
          - model_score: float score for predicted label [0.0, 1.0]
          - class_scores: dict mapping each class to its uncalibrated decision score
          - feature_vector: the 8 features passed to the model
          - calibrated: False (documenting score limitation)
    """
    clf = model if model is not None else load_model(model_path)
    features = extract_features(session)
    X = np.array([features], dtype=np.float64)

    probas = clf.predict_proba(X)[0]
    classes = clf.classes_

    score_dict = {str(cls_name): float(prob) for cls_name, prob in zip(classes, probas)}
    best_idx = int(np.argmax(probas))
    best_label = str(classes[best_idx])
    best_score = float(probas[best_idx])

    return {
        "predicted_label": best_label,
        "model_score": best_score,
        "class_scores": score_dict,
        "feature_vector": features,
        "calibrated": False,
    }


def run_training_pipeline(
    n_samples: int = 1500,
    save_path: Optional[Union[str, Path]] = None,
    random_state: int = 42,
) -> Dict[str, Any]:
    """Complete CLI entry point to train, persist, and evaluate the ML classifier.

    Strictly uses synthetic benchmark data; avoids Live Cowrie logs/database tables.
    Stratified 80/20 train/test split avoids data leakage.
    """
    target_save = Path(save_path) if save_path is not None else MODEL_PATH

    # 1. Generate synthetic dataset
    X, y = generate_synthetic_sessions(n_samples=n_samples, random_state=random_state)

    # 2. Stratified train/test split (80/20)
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.20,
        random_state=random_state,
        stratify=y,
    )

    # 3. Train and persist model
    clf = train_model(X_train, y_train, save_path=target_save)

    # 4. Evaluate on un-leaked test set
    benchmark_results = evaluate_model(clf, X_test, y_test)
    benchmark_results["saved_model_path"] = str(target_save)
    benchmark_results["train_samples"] = len(X_train)
    benchmark_results["test_samples"] = len(X_test)

    return benchmark_results


if __name__ == "__main__":
    import pprint
    print("=== Training Machine Learning Model on Synthetic Honeynet Benchmark ===")
    results = run_training_pipeline()
    print("\n[BENCHMARK EVALUATION SUMMARY]")
    pprint.pprint(results["classification_report"])
    print(f"\nModel saved successfully to: {results['saved_model_path']}")
    print(f"Notice: {results['disclaimer']}")


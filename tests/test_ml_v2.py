"""ML V2: report provenance, uncertainty, drift, and safe external evaluation."""
import csv
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import unittest
import numpy as np
from src.ml.classifier import run_training_pipeline, load_model, predict_session
from src.ml.artifact_security import verified_model_bytes
from src.ml.evaluation import read_holdout, review_required, scenario_benchmark, evaluate_holdout
from src.ml.drift import distribution, compare
from src.ml.features import FEATURE_NAMES, extract_features
from src.alerts import evaluate_session_alerts


class TestMLV2(unittest.TestCase):
    def test_signed_report_and_separate_scenario_evaluation(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"model.joblib"
            result=run_training_pipeline(150,path)
            _,metadata=verified_model_bytes(path)
            report=json.loads(metadata)
            self.assertEqual(report["evaluation_version"],2)
            self.assertEqual(report["classification_report"],result["classification_report"])
            self.assertEqual(report["scenario_benchmark"]["samples"],9)
            self.assertFalse(report["scenario_benchmark"]["real_world_validated"])
            self.assertEqual(scenario_benchmark(load_model(path)),report["scenario_benchmark"])
            self.assertEqual(set(report["training_reference"]),set(FEATURE_NAMES))

    def test_review_heuristics_and_rule_fallback(self):
        self.assertTrue(review_required([.40,.35,.25]))
        self.assertTrue(review_required([.62,.37,.01],[3],[[0,2]]))
        self.assertEqual(review_required([.90,.08,.02]),[])
        s={"session_id":"test","login_attempts":10,"downloads_count":1}
        alerts=evaluate_session_alerts(s,{"predicted_label":"MALICIOUS","model_score":.99,"review_required":True})
        self.assertNotIn("ml_malicious_session",{a["alert_type"] for a in alerts})
        self.assertIn("download_attempt",{a["alert_type"] for a in alerts})
        self.assertEqual(extract_features({"duration_sec":float("inf")})[0],0)

    def test_drift_minimum_and_shift(self):
        a=np.zeros((100,8))
        b=np.ones((100,8))*10
        ref=distribution(a)
        self.assertEqual(compare(ref,a[:99])["status"],"INSUFFICIENT_DATA")
        self.assertEqual(compare(ref,a)["status"],"NO_LARGE_SHIFT")
        self.assertEqual(compare(ref,b)["status"],"SHIFT_OBSERVED")

    def test_external_holdout_validation(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"test.csv"
            rows=[[i+1,1,0,0,0,0,0,0,("BENIGN","SUSPICIOUS","MALICIOUS")[i%3]] for i in range(30)]
            def write(rows):
                with path.open("w",newline="",encoding="utf-8") as handle:
                    writer=csv.writer(handle)
                    writer.writerow([*FEATURE_NAMES,"label"]);writer.writerows(rows)
            write(rows)
            X,y,digest=read_holdout(path)
            self.assertEqual(X.shape,(30,8))
            self.assertEqual(len(digest),64)
            write(rows+[rows[0]])
            with self.assertRaises(ValueError):read_holdout(path)

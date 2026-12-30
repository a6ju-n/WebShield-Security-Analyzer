import os
import unittest
from unittest.mock import patch
import numpy as np
import pandas as pd
from pathlib import Path

from ML.external_evaluation import url_key, metric_row
from ML.inference import normalize_tfidf, score_urls, hybrid_config
from ML.prediction_service import predict_url
from ML.feature_extraction_v2 import extract_features
from ML.feature_extraction_v21 import extract_features as features_v21


class MLTests(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(normalize_tfidf("HTTPS://example.com/#x"), "example.com")
        self.assertEqual(extract_features("https://example.com/"), extract_features("example.com"))
        self.assertEqual(features_v21("https://www.example.com/a"), features_v21("example.com/a"))

    def test_external_key(self):
        self.assertEqual(url_key("https://Example.com/"), url_key("example.com"))
        self.assertEqual(url_key("http://www.example.com/path")[0], "example.com")
        self.assertIsNone(url_key("ftp://example.com"))
        self.assertIsNone(url_key(None))

    def test_phishing_positive_metrics(self):
        m = metric_row([0, 1, 0, 1], [.9, .1, .2, .8], .5)
        self.assertEqual((m["tp"], m["tn"], m["fp"], m["fn"]), (1, 1, 1, 1))

    def test_historical_reproduction(self):
        sample = pd.read_csv(Path(__file__).parent / "ML/models/v31/diagnostic_predictions_v31.csv")
        scores = score_urls(sample.URL, names=("v31_hybrid",))
        np.testing.assert_allclose(scores["v31_hybrid"], sample.Hybrid_Score, atol=1e-6)
        self.assertEqual(hybrid_config()["Threshold"], .403536363374619)

    @patch.dict(os.environ, {"WEBSHIELD_EXPERIMENTAL_ML": "1"})
    @patch("ML.inference.score_urls", return_value={"v31_hybrid": np.array([.42])})
    def test_threshold_and_rules_separate(self, mock):
        result = predict_url("https://example.com")
        self.assertEqual(result["classification"], "Potential phishing")
        self.assertEqual(result["model_score"], 42)
        self.assertEqual(result["rule_score"], result["score"])

    @patch.dict(os.environ, {"WEBSHIELD_EXPERIMENTAL_ML": "1"})
    @patch("ML.inference.score_urls", side_effect=FileNotFoundError)
    def test_missing_artifact_fallback(self, mock):
        result = predict_url("https://example.com")
        self.assertTrue(result["fallback"])
        self.assertEqual(result["method"], "rules")
        self.assertIsNone(result["model_score"])

    @patch.dict(os.environ, {"WEBSHIELD_EXPERIMENTAL_ML": "1"})
    @patch("ML.inference.score_urls")
    def test_verdict_uses_unrounded_scores_and_keeps_rule_evidence(self, model):
        threshold = hybrid_config()["Threshold"]
        for delta, flagged in [(-.000001, False), (0, True)]:
            model.return_value = {"v31_hybrid": np.array([threshold + delta])}
            result = predict_url("https://example.org/")
            self.assertEqual(result["model_score"], 40.35)
            self.assertIs(result["model_flagged"], flagged)
            self.assertEqual(result["rule_level"], "Low")

    @patch.dict(os.environ, {"WEBSHIELD_EXPERIMENTAL_ML": "0"})
    def test_destination_omits_userinfo_and_query(self):
        result = predict_url("https://example.org@portal.example.net/login?code=private")
        self.assertEqual(result["hostname"], "portal.example.net")
        self.assertIsNone(result["model_flagged"])
        self.assertNotIn("private", str(result))

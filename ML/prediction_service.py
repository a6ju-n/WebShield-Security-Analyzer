"""Public URL-text prediction, retaining rules separately from experimental ML."""
import logging
import os
from time import perf_counter
from urllib.parse import urlsplit
from scanner.phishing_detector import analyze_url

LOG = logging.getLogger(__name__)


def predict_url(url, version="V3.1"):
    start = perf_counter()
    rules = analyze_url(url)
    host = urlsplit(url if "://" in url else "http://" + url).hostname
    result = dict(rules, hostname=host, model_flagged=None, rule_score=rules["score"], rule_level=rules["level"],
                  method="rules", model_version=None, fallback=False,
                  model_score=None, classification="Not classified by ML",
                  explanation="URL text indicators only; a low score is not proof of safety.")
    # Retain a rules-only switch during independent evaluation.
    if os.getenv("WEBSHIELD_EXPERIMENTAL_ML", "1") == "1":
        try:
            from ML.inference import score_urls, hybrid_config
            if version == "V3.1":
                score = float(score_urls([url], names=("v31_hybrid",))["v31_hybrid"][0])
            else:
                from ML.retraining import updated_score, load_candidate
                score = float(updated_score([url], load_candidate(version))[0])
            threshold = hybrid_config()["Threshold"]
            phishing = score >= threshold
            result.update(method="experimental ML", model_version=version, model_flagged=phishing,
                          model_score=round(score * 100, 2), threshold=threshold,
                          classification="Potential phishing" if phishing else "Lower model risk",
                          explanation="Experimental model score, not a calibrated probability. "
                                      "Independent evaluation is pending; review rule indicators separately.")
        except Exception as exc:
            LOG.warning("Experimental ML unavailable: %s", type(exc).__name__)
            result.update(fallback=True, explanation="ML unavailable; rule-based indicators only.")
    result["processing_ms"] = round((perf_counter() - start) * 1000, 2)
    return result

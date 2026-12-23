"""v37: unified scoring direction — high score = safe everywhere."""
from app.services.payment_screenshot_engine import (
    ANALYSIS_VERSION,
    _sync_score_metadata,
)


def _sync(risk):
    result = {"risk_percentage": risk}
    _sync_score_metadata(result)
    return result


def test_version_bumped_for_cache_bust():
    assert ANALYSIS_VERSION == "payment-vision-v37"


def test_genuine_high_safety_score():
    r = _sync(7)
    assert r["safety_score"] == 93
    assert r["safety_percentage"] == 93
    assert r["risk_percentage"] == 7  # compat only
    assert r["score_direction"] == "high_is_safe"


def test_fake_low_safety_score():
    r = _sync(93)
    assert r["safety_score"] == 7
    assert r["risk_percentage"] == 93


def test_suspicious_mid_safety_score():
    r = _sync(55)
    assert r["safety_score"] == 45


def test_bands_documented():
    r = _sync(10)
    assert r["score_bands"] == {
        "SAFE": "66-100",
        "SUSPICIOUS": "26-65",
        "SCAM": "0-25",
    }


def test_score_clamped():
    assert _sync(150)["safety_score"] == 0
    assert _sync(-5)["safety_score"] == 100

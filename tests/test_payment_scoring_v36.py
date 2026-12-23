"""v36 scoring bands + result quality (23 Dec 2026 staging audit)."""
from app.services.payment_screenshot_engine import (
    ANALYSIS_VERSION, _canonical_app_name, _evidence_tier_score,
    calibrate_observations,
)
from tests.test_payment_replica_tells_v35 import obs as make_obs


def tier(**kw):
    base = dict(weak=0, moderate=0, strong=0, impossible=0,
                cross_check_passes=0, tell_strong=0, tell_moderate=0,
                tell_passes=0, confirmed_fake=False, unreadable=False,
                weak_stack=False, app_known=True, state_known=True)
    return _evidence_tier_score(**{**base, **kw})


def test_version_bumped_for_cache():
    assert ANALYSIS_VERSION == "payment-vision-v36"


def test_genuine_band_0_15():
    for weak in range(4):
        verdict, score, _ = tier(weak=weak)
        assert verdict == "SAFE" and score <= 15
    assert tier(weak=3, app_known=False, state_known=False)[1] <= 15


def test_single_strong_tell_is_suspicious_not_scam():
    verdict, score, det = tier(strong=1, tell_strong=1, tell_passes=2, weak=1)
    assert verdict == "SUSPICIOUS" and 40 <= score <= 70 and not det


def test_decisive_combinations_are_scam_85_plus():
    assert tier(strong=3, tell_strong=3, tell_moderate=2)[0:2][0] == "SCAM"
    assert tier(strong=3, tell_strong=3, tell_moderate=2)[1] >= 85
    assert tier(strong=1, cross_check_passes=2, impossible=1)[1] >= 85
    assert tier(moderate=2, tell_moderate=2)[0] == "SUSPICIOUS"


def test_single_pass_cross_check_suspicious():
    verdict, score, _ = tier(strong=1, cross_check_passes=1)
    assert verdict == "SUSPICIOUS" and score >= 65


def test_app_name_null_and_long_become_unknown():
    obs = make_obs(app_name="null", app_key="null")
    assert _canonical_app_name(obs) == "Unknown"
    obs = make_obs(app_name="UPI/ICICI receipt (exact app not identifiable)", app_key="unknown")
    assert _canonical_app_name(obs) == "Unknown"
    assert _canonical_app_name(make_obs()) == "PhonePe"


def test_genuine_confidence_not_pinned_low():
    result = calibrate_observations([make_obs()])
    assert result["verdict"] == "SAFE" and result["risk_percentage"] <= 15
    assert result["confidence"] in {"medium", "high"}

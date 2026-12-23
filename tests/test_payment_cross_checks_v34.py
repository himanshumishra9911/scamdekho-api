"""v34 fixes from the 23 Dec 2026 baseline (21 genuine / 6 edited fakes).

Baseline failures covered here:
- amount-edited fakes scored SAFE because figures were never compared
  against amount-in-words or the repeated debited amount;
- weak noise claims saturated scoring so genuine and fake both landed ~28;
- BHIM's genuine red "Payment Failed" header floored to SUSPICIOUS;
- Navi/GPay app detection returned null and a PhonePe merchant screen was
  misidentified as Paytm.
"""

import numpy as np

import app.services.payment_screenshot_engine as engine
from app.services.payment_local_forensics import (
    LocalForensicsResult,
    _large_red_overlay,
)
from app.services.payment_screenshot_engine import (
    ExtractedFields,
    ModelPassResult,
    PaymentObservation,
    ReplicaTriage,
    _apply_amount_cross_checks,
    _apply_app_identity_hints,
    _apply_local_overlay_floor,
    _apply_weighted_ensemble,
    _forensic_logic_score,
    _parse_amount_figures,
    _parse_amount_words,
    _payment_state_from_headline,
    _replica_triage_to_observation,
    calibrate_observations,
)


def observation(**overrides) -> PaymentObservation:
    data = {
        "app_name": "Paytm",
        "app_key": "paytm",
        "app_confidence": 80,
        "screenshot_kind": "payment_success",
        "readability": "clear",
        "payment_state": "success",
        "fields": {
            "amount": "₹5,000",
            "amount_in_words": "Five Hundred Rupees",
            "secondary_amount": None,
            "transaction_id": "620688248847",
            "upi_id": "user@ptyes",
            "recipient_name": "Example",
            "sender_name": None,
            "bank_name": None,
            "timestamp": "22 Dec, 12:26 PM",
            "status_text": "Paid Successfully",
            "transaction_label": "Money Transfer",
        },
        "tampering_evidence": [],
        "impossible_inconsistencies": [],
        "benign_limitations": [],
        "content_risk_signals": [],
        "authenticity_assessment": "no_evidence_of_manipulation",
        "fake_probability": 20,
        "confidence": "low",
        "reasons": [],
    }
    data.update(overrides)
    return PaymentObservation(**data)


def local_forensics(**overrides) -> LocalForensicsResult:
    data = {
        "known_fake": None,
        "red_overlay_candidate": False,
        "red_overlay_area_ratio": 0.0,
        "attention_overlay_candidate": False,
        "attention_overlay_area_ratio": 0.0,
        "explicit_overlay_term": None,
        "annotation_overlay_term": None,
        "latency_ms": 1,
    }
    data.update(overrides)
    return LocalForensicsResult(**data)


def test_parse_amount_words_indian_scales_and_paise():
    assert _parse_amount_words("Rupees Five Hundred Only") == 500
    assert _parse_amount_words("Rupees Three Thousand Only") == 3000
    assert _parse_amount_words("Four Thousand Eight Hundred Fifty Rupees") == 4850
    assert _parse_amount_words("One Lakh Twenty Thousand Five Hundred") == 120500
    assert _parse_amount_words("Two Crore Fifty Lakh") == 25000000
    assert _parse_amount_words("Five Hundred Rupees and Fifty Paise") == 500.5
    assert _parse_amount_words("Rupees Five Hundred and Paise Fifty Only") == 500.5
    assert _parse_amount_words("not an amount") is None
    assert _parse_amount_words(None) is None


def test_parse_amount_figures():
    assert _parse_amount_figures("₹5,600.00") == 5600
    assert _parse_amount_figures("₹84") == 84
    assert _parse_amount_figures("Rs 1,234.87") == 1234.87
    assert _parse_amount_figures(None) is None


def test_figures_vs_words_mismatch_is_strong_evidence():
    obs = _apply_amount_cross_checks(observation())
    assert obs.tampering_evidence[0].strength == "strong"
    assert obs.tampering_evidence[0].category == "transaction_data"
    assert obs.impossible_inconsistencies
    assert obs.authenticity_assessment == "uncertain"
    # Idempotent.
    again = _apply_amount_cross_checks(obs)
    assert len(again.tampering_evidence) == 1


def test_matching_amounts_produce_no_cross_check_evidence():
    obs = observation(
        fields=ExtractedFields(
            amount="₹500",
            amount_in_words="Five Hundred Rupees",
            secondary_amount="₹500",
            transaction_id="1",
            upi_id=None,
            recipient_name=None,
            sender_name=None,
            bank_name=None,
            timestamp=None,
            status_text="Paid Successfully",
        )
    )
    _apply_amount_cross_checks(obs)
    assert obs.tampering_evidence == []
    assert obs.authenticity_assessment == "no_evidence_of_manipulation"


def test_headline_vs_debited_amount_mismatch_is_caught():
    obs = observation(
        fields=ExtractedFields(
            amount="₹8,400",
            amount_in_words=None,
            secondary_amount="₹84",
            transaction_id="T2612182013356548420773",
            upi_id="paytmqr659zrn@ptys",
            recipient_name="MITLESH",
            sender_name=None,
            bank_name=None,
            timestamp=None,
            status_text="Transaction Successful",
            transaction_label="PhonePe Transaction ID",
        )
    )
    _apply_amount_cross_checks(obs)
    assert len(obs.tampering_evidence) == 1
    assert "repeated amount" in obs.tampering_evidence[0].description


def test_single_pass_cross_check_floors_suspicious_two_passes_scam():
    for passes, expected_verdict, expected_floor in (
        (1, "SUSPICIOUS", 62),
        (2, "SCAM", 78),
    ):
        observations = [
            _apply_amount_cross_checks(observation()) for _ in range(passes)
        ]
        result = calibrate_observations(observations)
        model_passes = [
            ModelPassResult(
                observation=obs, model="test", view_count=1, raw_model_score=30
            )
            for obs in observations
        ]
        _apply_weighted_ensemble(result, model_passes, local_forensics())
        assert result["verdict"] == expected_verdict
        assert result["risk_percentage"] >= expected_floor
        assert result["evidence_summary"]["amount_cross_check_mismatches"] == 1  # deduped v36


def test_benign_weak_noise_is_filtered_before_stacking():
    triage = ReplicaTriage(
        app_name="Navi",
        app_key="navi",
        app_confidence=70,
        headline_text="Payment successful",
        transaction_label="Navi transaction ID",
        transaction_id="643887816472",
        amount="₹500",
        upi_id="user@ptyes",
        recipient_name="Example",
        sender_name=None,
        bank_name=None,
        timestamp="13 Mar 2026, 9:30 AM",
        readability="clear",
        wording_errors=["None visible", "Timestamp year is future"],
        app_identity_conflicts=[],
        transaction_format_anomalies=[
            "UPI transaction ID is 12 digits; reference formats vary by PSP",
            "Missing UPI reference pairing",
        ],
        component_style_conflicts=["Receipt card style differs from typical layouts"],
        benign_explanations=[],
        assessment="likely_genuine",
        replica_probability=46,
        confidence="low",
        reasons=[],
    )
    obs = _replica_triage_to_observation(triage)
    assert obs.tampering_evidence == []
    assert obs.authenticity_assessment == "no_evidence_of_manipulation"


def test_weak_signals_stack_in_forensic_score():
    result = {
        "payment_state": "success",
        "evidence_summary": {
            "weak": 4,
            "moderate": 0,
            "strong": 0,
            "impossible_inconsistencies": 0,
            "replica_app_moderate": 0,
            "clean_votes": 0,
        },
    }
    # v36: 2 base + weak capped at 6 = 8 (weak noise barely moves score).
    assert _forensic_logic_score(result, local_forensics()) == 8


def test_solid_red_header_band_is_not_red_overlay():
    rgb = np.full((1000, 450, 3), 20, dtype=np.uint8)
    rgb[:300, :] = (140, 10, 10)  # BHIM-style failed header
    candidate, area_ratio = _large_red_overlay(rgb)
    assert candidate is False
    assert area_ratio > 0.1


def test_red_annotation_ink_is_still_red_overlay():
    rgb = np.full((1000, 450, 3), 255, dtype=np.uint8)
    rgb[350:430, 40:410] = (230, 10, 10)  # annotation band over receipt
    candidate, _ = _large_red_overlay(rgb)
    assert candidate is True


def test_failed_state_exempts_overlay_floor_and_forensic_points():
    result = {
        "verdict": "SAFE",
        "risk_percentage": 28,
        "payment_state": "failed",
        "why": [],
        "visual_forensics": [],
        "evidence_summary": {"weak": 0, "moderate": 0, "strong": 0,
                             "impossible_inconsistencies": 0,
                             "replica_app_moderate": 0, "clean_votes": 1},
        "pattern_match": {"found": False, "match_count": 0},
    }
    local = local_forensics(
        red_overlay_candidate=True,
        red_overlay_area_ratio=0.17,
        attention_overlay_candidate=True,
        attention_overlay_area_ratio=0.27,
    )
    _apply_local_overlay_floor(result, local)
    assert result["verdict"] == "SAFE"
    assert _forensic_logic_score(result, local) <= 4


def test_payment_state_from_headline():
    assert _payment_state_from_headline("Payment Failed") == (
        "failed",
        "payment_failed",
    )
    assert _payment_state_from_headline("Payment successful") == (
        "success",
        "payment_success",
    )
    assert _payment_state_from_headline("Processing") == (
        "pending",
        "payment_pending",
    )
    assert _payment_state_from_headline(None)[0] == "unknown"


def test_app_identity_hints_navi_gpay_phonepe():
    navi = observation(
        app_name="null",
        app_key="null",
        app_confidence=0,
        fields=ExtractedFields(
            amount="₹850",
            transaction_id="613193885112",
            upi_id=None,
            recipient_name=None,
            sender_name=None,
            bank_name=None,
            timestamp=None,
            status_text="Payment received",
            transaction_label="UPI transaction ID / Navi transaction ID",
        ),
    )
    _apply_app_identity_hints(navi)
    assert (navi.app_key, navi.app_name) == ("navi", "Navi")
    assert navi.app_confidence >= 80

    gpay = observation(
        app_name="null",
        app_key="upi",
        app_confidence=20,
        fields=ExtractedFields(
            amount="₹1",
            transaction_id="635775980323",
            upi_id=None,
            recipient_name=None,
            sender_name=None,
            bank_name=None,
            timestamp=None,
            status_text="Completed",
            transaction_label="Google transaction ID",
        ),
    )
    _apply_app_identity_hints(gpay)
    assert (gpay.app_key, gpay.app_name) == ("google_pay", "Google Pay")

    phonepe = observation(
        app_name="Paytm",
        app_key="paytm",
        app_confidence=72,
        fields=ExtractedFields(
            amount="₹350",
            transaction_id="T2609231706394189558473",
            upi_id="paytmqr5jij6m@ptys",
            recipient_name="KUMAR ENGINEERS",
            sender_name=None,
            bank_name=None,
            timestamp=None,
            status_text="Transaction Successful",
            transaction_label="PhonePe Transaction ID",
        ),
        tampering_evidence=[
            {
                "category": "replica_app",
                "strength": "weak",
                "description": "Wording Variant inconsistency: "
                "“PhonePe Transaction ID” shown on a Paytm receipt",
                "location": "payment interface",
                "observed_text": None,
            }
        ],
    )
    _apply_app_identity_hints(phonepe)
    assert (phonepe.app_key, phonepe.app_name) == ("phonepe", "PhonePe")
    # The misidentification claim is moved out of the evidence channel.
    assert phonepe.tampering_evidence == []

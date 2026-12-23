"""v35 replica/generator tells from real fakes supplied 23 Dec 2026.

Staging v34 scored all 7 real fakes SAFE: they are replica/template renders,
amount-consistent, so cross-checks cannot see them. Their placeholder data,
digit sequences, spelling, missing fields and non-existent layouts are
deterministically checkable from transcribed fields/visible_text.
"""
from app.services.payment_local_forensics import LocalForensicsResult
from app.services.payment_screenshot_engine import (
    ExtractedFields, ModelPassResult, PaymentObservation,
    _amount_cross_check_findings, _apply_replica_tells,
    _apply_weighted_ensemble, _replica_tell_findings,
    calibrate_observations,
)


def obs(**over):
    fields = {
        "amount": "₹500", "amount_in_words": None, "secondary_amount": None,
        "transaction_id": "620688248847", "upi_id": "user@ptyes",
        "recipient_name": "Real Person", "sender_name": "Sender",
        "bank_name": "State Bank Of India", "timestamp": "22 Dec 2026",
        "status_text": "Payment Successful", "transaction_label": None,
        "visible_text": None,
    }
    fields.update(over.pop("fields", {}))
    data = {
        "app_name": "PhonePe", "app_key": "phonepe", "app_confidence": 90,
        "screenshot_kind": "payment_success", "readability": "clear",
        "payment_state": "success", "fields": fields,
        "tampering_evidence": [], "impossible_inconsistencies": [],
        "benign_limitations": [], "content_risk_signals": [],
        "authenticity_assessment": "no_evidence_of_manipulation",
        "fake_probability": 20, "confidence": "low", "reasons": [],
    }
    data.update(over)
    return PaymentObservation(**data)


def strengths(o):
    return [s for s, _ in _replica_tell_findings(o)]


def test_placeholder_name_and_sequence_are_strong():
    o = obs(fields={"recipient_name": "PhonePe User", "upi_id": "9876543210@ybl",
                    "transaction_id": "T2405301620451234567890",
                    "amount_in_words": "Rupees Five Hundred Only"})
    assert strengths(o).count("strong") >= 2
    assert "moderate" in strengths(o)  # words on PhonePe


def test_yourname_and_masked_1234():
    o = obs(fields={"upi_id": "yourname@sbi",
                    "visible_text": "XXXX XXXX XXXX 1234 | DONE"})
    assert strengths(o).count("strong") >= 2


def test_spelling_and_ungrouped_amount():
    o = obs(app_name="Paytm", app_key="paytm",
            fields={"amount": "₹ 100000",
                    "visible_text": "sent sucessfully to Pinku ji"})
    assert strengths(o).count("moderate") >= 2


def test_missing_critical_fields():
    o = obs(fields={"recipient_name": None, "bank_name": "Banking Name",
                    "upi_id": None, "amount": "₹12,000"})
    assert strengths(o)  # blank-label + missing-fields


def test_genuine_like_screens_stay_silent():
    # Genuine BHIM received: no recipient/UPI but bank present.
    assert strengths(obs(app_name="BHIM", app_key="bhim", fields={
        "recipient_name": None, "upi_id": None, "bank_name": "Razorpay",
        "amount": "₹501.63"})) == []
    # Genuine Paytm: amount in words is normal, grouped amount.
    assert strengths(obs(app_name="Paytm", app_key="paytm", fields={
        "amount": "₹50,000", "amount_in_words": "Rupees Fifty Thousand Only"})) == []
    # Genuine PhonePe merchant: masked account, real txn id/date.
    assert strengths(obs(fields={
        "transaction_id": "T2612182013356548420773",
        "timestamp": "18 December 2026 at 8:13 PM",
        "sender_name": "XXXXXX2729", "amount": "₹84"})) == []


def test_phonepe_txn_id_date_mismatch():
    o = obs(fields={"transaction_id": "T2405301620459999999999",
                    "timestamp": "30 May 2025, 04:20 PM"})
    assert "moderate" in strengths(o)


def test_ensemble_floor_two_strong_is_scam():
    o = _apply_replica_tells(obs(fields={
        "recipient_name": "PhonePe User", "upi_id": "9876543210@ybl"}))
    result = calibrate_observations([o])
    passes = [ModelPassResult(observation=o, model="m", view_count=1,
                              raw_model_score=20)]
    _apply_weighted_ensemble(result, passes, LocalForensicsResult(known_fake=None,red_overlay_candidate=False,red_overlay_area_ratio=0.0,attention_overlay_candidate=False,attention_overlay_area_ratio=0.0,explicit_overlay_term=None,annotation_overlay_term=None,latency_ms=1))
    assert result["verdict"] == "SCAM" and result["risk_percentage"] >= 78
    assert result["evidence_summary"]["replica_tells"] >= 2


def test_ensemble_floor_two_moderate_is_suspicious():
    o = _apply_replica_tells(obs(app_name="Paytm", app_key="paytm", fields={
        "amount": "₹ 100000", "visible_text": "sent sucessfully"}))
    result = calibrate_observations([o])
    passes = [ModelPassResult(observation=o, model="m", view_count=1,
                              raw_model_score=20)]
    _apply_weighted_ensemble(result, passes, LocalForensicsResult(known_fake=None,red_overlay_candidate=False,red_overlay_area_ratio=0.0,attention_overlay_candidate=False,attention_overlay_area_ratio=0.0,explicit_overlay_term=None,annotation_overlay_term=None,latency_ms=1))
    assert result["verdict"] == "SUSPICIOUS" and result["risk_percentage"] >= 62


def test_apply_is_idempotent():
    o = obs(fields={"recipient_name": "PhonePe User"})
    _apply_replica_tells(o)
    n = len(o.tampering_evidence)
    _apply_replica_tells(o)
    assert len(o.tampering_evidence) == n


def test_bhim_banking_name_label_above_value_is_not_blank():
    # Genuine BHIM layout: label segment, then recipient value segment.
    # v35 staging floored all 6 genuine BHIM receipts to SUSPICIOUS.
    for visible in (
        "BHIM - Bharat's Own Payments App | Paid | ₹180.00 | Banking Name | "
        "ZEPTONOW | Transaction ID | 213447569926 | Remarks | NO REMARK",
        "Payment Failed | ₹10.00 | Banking Name | Shikhar Tripathi | "
        "Transaction ID | 221210094532",
    ):
        o = obs(app_name="BHIM", app_key="bhim", fields={
            "amount": "₹180.00", "recipient_name": "ZEPTONOW",
            "bank_name": "State Bank Of India", "visible_text": visible})
        assert strengths(o) == []


def test_blank_banking_name_before_next_label_still_fires():
    # Real replica fake ₹12,000: label, then next field label, no value.
    o = obs(app_name="Unknown", app_key="unknown", fields={
        "amount": "₹12,000", "recipient_name": None, "bank_name": None,
        "upi_id": None,
        "visible_text": "Transaction Successful | Paid to | Banking Name : | "
                        "Transfer Details | Transaction ID | T2510072029100316511672"})
    found = _replica_tell_findings(o)
    assert ("strong", "Replica tell: field label with blank value") in found
    assert "moderate" in strengths(o)  # missing critical fields too


def test_blank_remarks_and_inline_name_value_stay_silent():
    o = obs(fields={
        "visible_text": "Payment Successful | Banking Name: Real Person | "
                        "Remarks | | Transaction ID | 620688248847"})
    assert strengths(o) == []


def test_navi_loan_amount_is_not_secondary_cross_check():
    # Genuine Navi loan receipt: dues paid ₹3,500, loan amount ₹10,000.
    o = obs(app_name="Navi", app_key="navi", fields={
        "amount": "₹3,500", "secondary_amount": "₹10,000",
        "recipient_name": None, "bank_name": None, "upi_id": None,
        "visible_text": "Payment successful | ₹3,500 | Dues clearance of | "
                        "Navi cash loan | Loan account no. : 010015379977 | "
                        "Loan details | Loan amount | ₹10,000 | "
                        "Annual interest | 27.02%"})
    assert _amount_cross_check_findings(o) == []
    assert strengths(o) == []  # loan receipt: no blank-recipient tell


def test_debited_secondary_mismatch_still_fires():
    # Edited PhonePe fake: headline ₹8,400 vs debited ₹84 must still catch.
    o = obs(fields={
        "amount": "₹8,400", "secondary_amount": "₹84",
        "visible_text": "Payment Successful | ₹8,400 | Debited from | "
                        "State Bank Of India | ₹84"})
    assert _amount_cross_check_findings(o)


def test_model_mimicked_replica_tell_is_stripped():
    # "Replica tell:" is code-owned; a model claim using the prefix must not
    # bypass deterministic exemptions (e.g. BHIM Banking Name layout).
    from app.services.payment_screenshot_engine import VisualEvidence
    o = obs(app_name="BHIM", app_key="bhim", fields={
        "amount": "₹180.00", "recipient_name": "ZEPTONOW",
        "bank_name": "State Bank Of India",
        "visible_text": "Paid | Banking Name | ZEPTONOW | Transaction ID | 213447569926"})
    o.tampering_evidence.append(VisualEvidence(
        category="replica_app", strength="strong",
        description="Replica tell: field label with blank value",
        location="receipt fields",
        observed_text="Replica tell: field label with blank value"))
    _apply_replica_tells(o)
    assert o.tampering_evidence == []


def test_analysis_version_bumped_for_cache_invalidation():
    # Scan cache key includes ANALYSIS_VERSION; the BHIM fix must not serve
    # pre-fix v35 cached results (72h TTL, shared Mongo).
    from app.services import payment_screenshot_engine as engine
    assert engine.ANALYSIS_VERSION == "payment-vision-v35.1"

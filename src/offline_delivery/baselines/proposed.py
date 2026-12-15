"""Proposed: OAC + signed mandatory policy + FARE + AOAP (+ simulated independent
assurance on step-up) + DSHR + SAR."""
from .interface import SystemProfile

PROFILE = SystemProfile(name="PROPOSED", credential="oac", holder_proof=True, checks_recipient_key=True,
                        status_age_limit="policy", fixed_max_age_s=None, fare=True, step_up=True,
                        checks_policy_binding=True, receipt="dshr", session_bound_record=True)


def all_profiles(b3_max_age_s: int | None = None) -> dict:
    from .b1_static_qr import PROFILE as B1
    from .b2_signed_credential import PROFILE as B2
    from .b3_fixed_freshness import PROFILE as B3
    from .b3f_fixed_rule import PROFILE as B3F
    b3 = B3.with_fixed_age(b3_max_age_s) if b3_max_age_s else B3
    return {"B1": B1, "B2": B2, "B3": b3, "B3F": B3F, "PROPOSED": PROFILE}

"""B3F Fixed Freshness + Fixed Step-up: the PROPOSED architecture (OAC, AOAP, simulated
independent assurance, DSHR, SAR) with FARE's risk adaptation removed. A calibrated signed
status-age limit plus ONE fixed step-up rule ("value_floor": the signed high-value floor only;
"always": every offline delivery) - so a PROPOSED vs B3F comparison isolates risk adaptivity.
Executed through the FARE code path with a degenerate policy (``experiments.calibration.b3f_params``):
weights (1,0,0,0), step-up threshold 0 ("always") or unreachable 1.01 ("value_floor"), defer 1.01."""
from .interface import SystemProfile

PROFILE = SystemProfile(name="B3F", credential="oac", holder_proof=True, checks_recipient_key=True,
                        status_age_limit="policy", fixed_max_age_s=None, fare=True, step_up=True,
                        checks_policy_binding=True, receipt="dshr", session_bound_record=True, adaptive=False)

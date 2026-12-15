"""B3 Fixed Freshness: B2 plus a fixed status-age limit (tuned on the validation split,
never on test) and a recipient-signed receipt (not session/transcript bound)."""
from .interface import SystemProfile

DEFAULT_MAX_AGE_S = 4 * 3600  # replaced by the validation-tuned value in experiments

PROFILE = SystemProfile(name="B3", credential="oac", holder_proof=True, checks_recipient_key=True,
                        status_age_limit="fixed", fixed_max_age_s=DEFAULT_MAX_AGE_S, fare=False, step_up=False,
                        checks_policy_binding=False, receipt="signed", session_bound_record=False)

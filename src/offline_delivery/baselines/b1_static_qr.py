"""B1 Static QR: issuer-SIGNED, expiry-bound BEARER token (the OAC bytes are reused as the
token). Bob checks issuer signature, order/package/courier binding, validity window and
cached known revocation. No holder proof: whoever shows the QR is accepted. Basic,
unsigned courier receipt. Deliberately not strengthened into B2."""
from .interface import SystemProfile

PROFILE = SystemProfile(name="B1", credential="bearer_token", holder_proof=False, checks_recipient_key=False,
                        status_age_limit="none", fixed_max_age_s=None, fare=False, step_up=False,
                        checks_policy_binding=False, receipt="basic", session_bound_record=False)

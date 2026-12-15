"""B2 Signed Credential: verified key-bound credential + Ed25519 challenge-response with
fixed checks (signature, binding, validity window, cached known revocation). No status-age
limit and no risk engine. Basic unsigned courier receipt."""
from .interface import SystemProfile

PROFILE = SystemProfile(name="B2", credential="oac", holder_proof=True, checks_recipient_key=True,
                        status_age_limit="none", fixed_max_age_s=None, fare=False, step_up=False,
                        checks_policy_binding=False, receipt="basic", session_bound_record=False)

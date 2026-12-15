"""Common system interface. All four systems share one actor implementation whose
behaviour is selected by an explicit, documented capability profile, so that the only
differences between systems are the ones listed in Table T03."""
from __future__ import annotations

from dataclasses import dataclass, replace


@dataclass(frozen=True)
class SystemProfile:
    name: str
    credential: str              # "bearer_token" | "oac"
    holder_proof: bool           # challenge-response with recipient key
    checks_recipient_key: bool   # credential's recipient key must equal assignment's
    status_age_limit: str        # "none" | "fixed" | "policy"
    fixed_max_age_s: int | None  # B3 tuned limit
    fare: bool                   # risk adaptation after mandatory checks
    step_up: bool                # independent assurance when FARE asks for it
    checks_policy_binding: bool  # OAC must reference Bob's cached signed policy
    receipt: str                 # "basic" | "signed" | "dshr"
    session_bound_record: bool
    adaptive: bool = True        # False: FARE path runs a fixed (non-risk) rule (B3F)

    def with_fixed_age(self, seconds: int) -> "SystemProfile":
        return replace(self, fixed_max_age_s=int(seconds))

    def capabilities(self) -> dict[str, str]:
        return {
            "System": self.name,
            "Credential": "signed bearer token" if self.credential == "bearer_token" else "signed OAC (key-bound)",
            "Holder proof": "Ed25519 challenge-response" if self.holder_proof else "none (bearer)",
            "Known revocation (cached status)": "yes",
            "Status-age limit": {"none": "none (credential validity only)",
                                 "fixed": "fixed, tuned on validation",
                                 "policy": "signed limit, tuned on validation"}[self.status_age_limit],
            "Risk adaptation": ("FARE (std/step-up/defer)" if self.adaptive else "none (fixed step-up rule)") if self.fare else "none",
            "Independent assurance": "simulated UV key on step-up" if self.step_up else "none",
            "Handover evidence": {"basic": "unsigned courier receipt", "signed": "recipient-signed receipt",
                                  "dshr": "dual-signed, session-bound DSHR"}[self.receipt],
            "SAR evidence verification": {"basic": "credential only", "signed": "credential + receipt signature",
                                          "dshr": "credential + transcript + DSHR"}[self.receipt]
                                         + ("" if self.receipt != "basic" or not self.holder_proof else " + transcript"),
            "Idempotency / package uniqueness": "yes (shared SAR transaction)",
        }

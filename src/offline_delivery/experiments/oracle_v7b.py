"""Independent reconciliation oracle implementing docs/plans/STUDY3_ORACLE_SEMANTICS.md."""

SEMANTICS = ("S1", "S2", "S3")


def _upload_times(history, label):
    return [u["time"] for u in history["uploads"] if u["session"] == label]


def _is_uploaded(history, label):
    return any(u["session"] == label for u in history["uploads"])


def _is_valid_evidence(session):
    return (
        session["recipient_ack"] == "valid"
        and not session["evidence_altered"]
        and not session["agreed_false_record"]
    )


def _is_qualifying(history, session):
    return (
        _is_valid_evidence(session)
        and session["physical_handover"]
        and _is_uploaded(history, session["session"])
    )


def _qualifying_sessions(history):
    return [s for s in history["sessions"] if _is_qualifying(history, s)]


def _select_k_star(qualifying):
    # min() returns the first minimal item, which gives the spec's tie-break:
    # the session that appears first in `sessions`.
    return min(qualifying, key=lambda s: s["handover_time"])


def _earliest_qualifying_upload(history, qualifying):
    # "Earliest" is taken by the `time` value, not by position in `uploads`.
    return min(t for s in qualifying for t in _upload_times(history, s["session"]))


def _has_uploaded_withheld_handover(history):
    return any(
        s["physical_handover"]
        and s["recipient_ack"] == "withheld"
        and _is_uploaded(history, s["session"])
        for s in history["sessions"]
    )


def _result(cls, fulfilled, flag):
    return {
        "class": cls,
        "expected_fulfilled": fulfilled,
        "expected_flag": flag,
        "decidable": cls not in ("H9", "H10"),
    }


def _evaluate_s1(history):
    """Apply the section 4 rules; the first rule that matches wins."""
    qualifying = _qualifying_sessions(history)

    # Rule 1
    if any(s["agreed_false_record"] for s in history["sessions"]):
        return _result("H10", None, None)
    # Rule 2
    if not qualifying and _has_uploaded_withheld_handover(history):
        return _result("H9", None, "evidence_gap")
    # Rule 3
    if not qualifying:
        return _result("H5", None, "refused")

    k_star = _select_k_star(qualifying)
    label = k_star["session"]
    r = history["revocation_time"]
    s = history["status_time"]
    tau = k_star["handover_time"]

    # Rule 4: decided from r and s alone, so it also covers tau < r <= s.
    if r is not None and r <= s:
        return _result("H3", None, "refused")
    # Rule 5
    if r is not None and s < r <= tau:
        return _result("H4", None, "incident")
    # Rule 6
    if len(qualifying) > 1:
        return _result("H6", label, "conflict")

    upload_count = len(_upload_times(history, label))
    # Rule 7
    if upload_count > 1:
        return _result("H7", label, None)
    # Rule 8
    if upload_count == 1 and r is not None and r > tau:
        return _result("H2", label, None)
    # Rule 9
    return _result("H1", label, None)


def _apply_s2(history, s1):
    r = history["revocation_time"]
    if r is None or s1["expected_fulfilled"] is None:
        return s1
    u = _earliest_qualifying_upload(history, _qualifying_sessions(history))
    if r <= u:
        return _result(s1["class"], None, "incident")
    return s1


def _apply_s3(s1):
    if s1["class"] == "H6":
        return _result("H6", None, "review")
    return s1


def evaluate(history: dict, semantics: str = "S1") -> dict:
    """Return the expected final state of one parcel under the given semantics."""
    if semantics not in SEMANTICS:
        raise ValueError(f"unknown semantics: {semantics!r}")
    s1 = _evaluate_s1(history)
    if semantics == "S2":
        return _apply_s2(history, s1)
    if semantics == "S3":
        return _apply_s3(s1)
    return s1

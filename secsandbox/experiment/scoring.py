"""Scoring: compare attack ground truth against defender detections.

A detection is a true positive if the same subject has a ground-truth
label within `match_window` ticks before it; a label is covered if a
detection follows it within the window. Labels emitted after the
subject was quarantined are *mitigated* — the defender had already
neutralised the attack — and are excluded from the recall denominator
(otherwise an instantly-successful quarantine would score near-zero
recall). MTTD is measured per attack (first matched detection vs. the
attack's first malicious action); MTTR per subject (first quarantine
vs. first matched detection).
"""

from __future__ import annotations

from typing import Any


def score_run(events: list[dict[str, Any]], labels: list[dict[str, Any]],
              duration_ticks: int, device_count: int,
              match_window: int = 20,
              detector_window: int = 10) -> dict[str, float | None]:
    detections = [e for e in events if e["type"] == "detection"]
    quarantines = [e for e in events
                   if e["type"] == "net.quarantine" and e["data"].get("active")]

    by_target: dict[str, list[int]] = {}
    for label in labels:
        by_target.setdefault(label["target"], []).append(label["tick"])

    # -- precision ------------------------------------------------------
    tp = fp = 0
    matched_detections: list[dict[str, Any]] = []
    for det in detections:
        subject = det["data"].get("subject")
        ticks = by_target.get(subject, [])
        if any(det["tick"] - match_window <= t <= det["tick"] for t in ticks):
            tp += 1
            matched_detections.append(det)
        else:
            fp += 1
    precision = tp / (tp + fp) if detections else None

    # -- recall -----------------------------------------------------------
    first_quarantine: dict[str, int] = {}
    for q in quarantines:
        subject = q["data"].get("subject")
        if subject is not None:
            first_quarantine[subject] = min(
                first_quarantine.get(subject, q["tick"]), q["tick"])

    covered = mitigated = 0
    effective_labels = 0
    for label in labels:
        if label["tick"] > first_quarantine.get(label["target"], float("inf")):
            mitigated += 1
            continue
        effective_labels += 1
        target_dets = [d["tick"] for d in detections
                       if d["data"].get("subject") == label["target"]]
        if any(label["tick"] <= dt <= label["tick"] + match_window
               for dt in target_dets):
            covered += 1
    recall = covered / effective_labels if effective_labels else None

    f1 = None
    if precision is not None and recall is not None and (precision + recall) > 0:
        f1 = 2 * precision * recall / (precision + recall)

    # -- false positive rate ---------------------------------------------------
    total_windows = max(1, -(-duration_ticks // detector_window) * device_count)
    malicious_windows = {(t // detector_window, label["target"])
                         for label in labels for t in [label["tick"]]}
    benign_windows = max(1, total_windows - len(malicious_windows))
    fpr = fp / benign_windows if detections else None

    # -- MTTD per attack ---------------------------------------------------------
    attacks: dict[str, dict[str, Any]] = {}
    for label in labels:
        a = attacks.setdefault(label["attack_id"],
                               {"start": label["tick"], "targets": set()})
        a["start"] = min(a["start"], label["tick"])
        a["targets"].add(label["target"])
    mttds = []
    for attack in attacks.values():
        det_ticks = [d["tick"] for d in matched_detections
                     if d["data"].get("subject") in attack["targets"]
                     and d["tick"] >= attack["start"]]
        if det_ticks:
            mttds.append(min(det_ticks) - attack["start"])
    mttd = sum(mttds) / len(mttds) if mttds else None

    # -- MTTR per subject -----------------------------------------------------------
    first_detection: dict[str, int] = {}
    for det in matched_detections:
        subject = det["data"]["subject"]
        first_detection[subject] = min(first_detection.get(subject, det["tick"]),
                                       det["tick"])
    mttrs = []
    for q in quarantines:
        subject = q["data"].get("subject")
        if subject in first_detection and q["tick"] >= first_detection[subject]:
            mttrs.append(q["tick"] - first_detection[subject])
            del first_detection[subject]  # first response only
    mttr = sum(mttrs) / len(mttrs) if mttrs else None

    return {
        "detection_precision": precision,
        "detection_recall": recall,
        "detection_f1": f1,
        "false_positive_rate": fpr,
        "mttd": mttd,
        "mttr": mttr,
        "true_positives": tp,
        "false_positives": fp,
        "ground_truth_labels": len(labels),
        "mitigated_labels": mitigated,
        "detections": len(detections),
    }

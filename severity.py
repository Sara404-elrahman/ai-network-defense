# Sara Abdelrahman Mohamed
"""Severity assessment: how dangerous is this finding, and how sure are we?

The detector says *what* happened.  This module turns a list of rule hits into
one comparable number between 0 and 100, built from five weighted features, and
maps it to the usual LOW / MEDIUM / HIGH / CRITICAL scale.  It also combines the
individual rule confidences into one overall confidence, because the decision
engine must know how much it is allowed to trust the evidence before it takes a
destructive action such as isolating a machine.
"""

from . import topology
from .events import Threat

LEVELS = ((75, "CRITICAL"), (50, "HIGH"), (25, "MEDIUM"), (0, "LOW"))


def level_for(score):
    for threshold, name in LEVELS:
        if score >= threshold:
            return name
    return "LOW"


def combine_confidence(detections):
    """Noisy-OR: two independent rules are worth more than either alone."""
    miss = 1.0
    for d in detections:
        miss *= (1.0 - d.confidence)
    return min(0.95, 1.0 - miss)


def assess(device, detections):
    """Score one device's findings on a 0-100 severity scale."""
    if not detections:
        return Threat(device=device)

    ordered = sorted(detections, key=lambda d: d.weight, reverse=True)
    rule_score = min(55.0, ordered[0].weight + 0.35 * sum(d.weight for d in ordered[1:]))

    dev = topology.device(device)
    asset_score = 3.0 * dev.criticality + 10.0 * dev.data_sensitivity
    success_score = 8.0 if any(d.success for d in detections) else 0.0
    volume_score = 10.0 * max(d.volume for d in detections)
    persist_score = 8.0 * max(d.persistence for d in detections)

    features = {
        "rule evidence": round(rule_score, 1),
        "asset value": round(asset_score, 1),
        "action succeeded": round(success_score, 1),
        "volume / rate": round(volume_score, 1),
        "persistence": round(persist_score, 1),
    }
    total = min(100.0, sum(features.values()))

    return Threat(
        device=device,
        detections=detections,
        severity=round(total, 1),
        level=level_for(total),
        confidence=round(combine_confidence(detections), 2),
        stage=max(d.stage for d in detections),
        features=features,
    )

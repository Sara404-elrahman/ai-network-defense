# Sara Abdelrahman Mohamed
"""Data structures shared by the detection and decision layers."""

from dataclasses import dataclass, field


@dataclass
class Flow:
    """One network connection record, as a flow-based monitor would log it."""
    t: int              # seconds since the scenario started
    src: str            # device name, or "internet"
    dst: str            # device name, or "internet"
    port: int
    proto: str
    out: int = 0        # bytes sent by src
    back: int = 0       # bytes received by src
    outcome: str = "ok"  # ok | denied | auth-fail


@dataclass
class Detection:
    """A single rule firing, with the evidence that triggered it."""
    rule: str
    device: str          # the device under suspicion
    evidence: str
    weight: float        # base weight of the rule, 0..40
    confidence: float    # how sure the detector is, 0..1
    stage: int           # attacker stage this implies (0..4)
    success: bool = False   # did the attacker's action actually work?
    volume: float = 0.0     # 0..1 size of the deviation
    persistence: float = 0.0  # 0..1 how long it kept going


@dataclass
class Threat:
    """The result of analysing one device's traffic."""
    device: str
    detections: list = field(default_factory=list)
    severity: float = 0.0
    level: str = "LOW"
    confidence: float = 0.0
    stage: int = 0
    features: dict = field(default_factory=dict)

    @property
    def rules(self):
        return [d.rule for d in self.detections]

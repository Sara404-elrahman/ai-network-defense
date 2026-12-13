# Sara Abdelrahman Mohamed
"""Detection layer: turns raw flow records into rule-based findings.

This is the cybersecurity half of the project.  Each rule is a small, readable
piece of detection logic of the kind a real IDS or SIEM uses (port-scan
detection, failed-login counting, beacon regularity, policy violation and
volume-based exfiltration detection).  Every rule returns its own evidence, so
the final decision can always be explained.
"""

import statistics
from collections import defaultdict

from . import topology
from .events import Detection

MB = 1024 * 1024


def _distinct_ports(flows, src):
    return {f.port for f in flows if f.src == src and f.outcome == "denied"}


def rule_port_scan(flows):
    """Many denied connections to different ports in a short window."""
    out = []
    by_src = defaultdict(list)
    for f in flows:
        if f.src in topology.DEVICES:
            by_src[f.src].append(f)
    for src, rows in by_src.items():
        ports = _distinct_ports(rows, src)
        denied = [f for f in rows if f.outcome == "denied"]
        if len(ports) >= 12 and len(denied) >= 12:
            targets = {f.dst for f in denied}
            out.append(Detection(
                rule="PORT_SCAN", device=src,
                evidence=f"{len(denied)} denied connections over {len(ports)} ports "
                         f"to {len(targets)} host(s)",
                weight=20, confidence=0.55, stage=0,
                volume=min(1.0, len(ports) / 40.0), persistence=0.4))
    return out


def rule_brute_force(flows):
    """Repeated failed authentications against one service."""
    out = []
    fails = defaultdict(list)
    for f in flows:
        if f.outcome == "auth-fail" and f.src in topology.DEVICES:
            fails[(f.src, f.dst, f.port)].append(f)
    for (src, dst, port), rows in fails.items():
        if len(rows) >= 8:
            span = rows[-1].t - rows[0].t
            out.append(Detection(
                rule="BRUTE_FORCE", device=src,
                evidence=f"{len(rows)} failed logins to {dst}:{port} in {span}s",
                weight=26, confidence=0.65, stage=1,
                volume=min(1.0, len(rows) / 60.0),
                persistence=min(1.0, len(rows) / 40.0)))
    return out


def rule_beacon(flows):
    """Regular, machine-timed connections to the same external address (C2)."""
    out = []
    by_dst = defaultdict(list)
    for f in flows:
        if f.dst == "internet" and f.src in topology.DEVICES:
            by_dst[(f.src, f.port)].append(f)
    for (src, port), rows in by_dst.items():
        if len(rows) < 8:
            continue
        times = [f.t for f in rows]
        gaps = [b - a for a, b in zip(times, times[1:])]
        mean = statistics.mean(gaps)
        if mean <= 0:
            continue
        jitter = statistics.pstdev(gaps) / mean if len(gaps) > 1 else 0
        if jitter < 0.20:
            out.append(Detection(
                rule="C2_BEACON", device=src,
                evidence=f"{len(rows)} connections to the Internet on port {port} "
                         f"every ~{int(mean)}s with {jitter * 100:.0f}% jitter",
                weight=30, confidence=0.70, stage=2,
                volume=0.6, persistence=min(1.0, len(rows) / 20.0)))
    return out


def rule_policy_violation(flows):
    """A successful connection the access policy never allows."""
    out = []
    seen = set()
    for f in flows:
        if f.src not in topology.DEVICES or f.dst not in topology.DEVICES:
            continue
        if f.outcome != "ok":
            continue
        if topology.may_reach(f.src, f.dst):
            continue
        if (f.src, f.dst) in seen:
            continue
        seen.add((f.src, f.dst))
        lateral = f.port in (445, 3389, 22)
        out.append(Detection(
            rule="LATERAL_MOVEMENT" if lateral else "POLICY_VIOLATION",
            device=f.src,
            evidence=f"allowed connection to {f.dst}:{f.port} which role "
                     f"'{topology.DEVICES[f.src].role}' may never open",
            weight=32 if lateral else 26,
            confidence=0.75 if lateral else 0.65,
            stage=2, success=True, volume=0.5, persistence=0.5))
    return out


def rule_exfiltration(flows, threshold_mb=50):
    """A large outbound transfer from a device to the Internet."""
    out = []
    sent = defaultdict(int)
    for f in flows:
        if f.dst == "internet" and f.src in topology.DEVICES:
            sent[f.src] += f.out
    for src, total in sent.items():
        mb = total / MB
        if mb >= threshold_mb:
            out.append(Detection(
                rule="DATA_EXFILTRATION", device=src,
                evidence=f"{mb:.0f} MB sent to {topology.EXTERNAL} "
                         f"(threshold {threshold_mb} MB)",
                weight=38, confidence=0.82, stage=4, success=True,
                volume=min(1.0, mb / 400.0), persistence=0.8))
    return out


def rule_off_hours(flows):
    """Heavy activity between midnight and 05:00, outside the work baseline."""
    out = []
    heavy = defaultdict(int)
    for f in flows:
        hour = (8 * 3600 + f.t) // 3600 % 24   # scenarios start at 08:00
        if 0 <= hour < 5 and f.src in topology.DEVICES:
            heavy[f.src] += f.out + f.back
    for src, total in heavy.items():
        if total > 20 * MB:
            out.append(Detection(
                rule="OFF_HOURS_ACTIVITY", device=src,
                evidence=f"{total / MB:.0f} MB moved between 00:00 and 05:00",
                weight=12, confidence=0.40, stage=1,
                volume=min(1.0, total / (200 * MB)), persistence=0.3))
    return out


def rule_mass_write(flows, threshold_mb=500):
    """A very large write towards an internal file server (ransomware behaviour)."""
    out = []
    written = defaultdict(int)
    for f in flows:
        if f.dst in topology.DEVICES and f.port in (445, 139) and f.src in topology.DEVICES:
            written[f.src] += f.out
    for src, total in written.items():
        mb = total / MB
        if mb >= threshold_mb:
            out.append(Detection(
                rule="MASS_WRITE", device=src,
                evidence=f"{mb:.0f} MB written to an internal file server on SMB",
                weight=34, confidence=0.70, stage=3, success=True,
                volume=min(1.0, mb / 2000.0), persistence=0.6))
    return out


RULES = (rule_port_scan, rule_brute_force, rule_beacon, rule_policy_violation,
         rule_exfiltration, rule_off_hours, rule_mass_write)


def detect(flows):
    """Run every rule and return all findings."""
    findings = []
    for rule in RULES:
        findings.extend(rule(flows))
    return findings


def group_by_device(findings):
    """Split findings per suspicious device."""
    grouped = defaultdict(list)
    for f in findings:
        grouped[f.device].append(f)
    return grouped

# Sara Abdelrahman Mohamed
"""Eight attack scenarios played on the simulated network.

Each scenario is a packet-level story: the flows a flow-monitor would record
while the incident happens.  Nothing here is random, so a demo always produces
the same output, which matters when the project is shown in front of a doctor.

"expected" is the response a human security analyst would consider correct; the
results section of the report compares it with what the AI actually chose.
"""

from .events import Flow
from .topology import EXTERNAL

MB = 1024 * 1024


def f(t, src, dst, port, proto, out=0, back=0, outcome="ok"):
    return Flow(t=t, src=src, dst=dst, port=port, proto=proto,
                out=out, back=back, outcome=outcome)


def _scan(src, targets, t0=0, step=2):
    """A port sweep: one denied connection per port."""
    ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
             443, 445, 1433, 3306, 3389, 5900, 8080, 8443, 9100, 554]
    flows, t = [], t0
    for target in targets:
        for port in ports:
            flows.append(f(t, src, target, port, "TCP", out=64, outcome="denied"))
            t += step
    return flows


def _normal_work(t0=0, count=6):
    """Ordinary business traffic, so the scenario is not only attack packets."""
    flows = []
    for i in range(count):
        t = t0 + i * 300
        flows.append(f(t, "emp-pc-01", "file-srv", 445, "SMB", out=2 * MB, back=8 * MB))
        flows.append(f(t, "hr-pc-01", "file-srv", 445, "SMB", out=1 * MB, back=3 * MB))
        flows.append(f(t, "fin-pc-01", "web-srv", 443, "HTTPS", out=200_000, back=4 * MB))
        flows.append(f(t, "web-srv", "db-srv", 3306, "MySQL", out=40_000, back=900_000))
    return flows


SCENARIOS = [
    {
        "id": "recon",
        "title": "Port scan from an employee workstation",
        "story": "emp-pc-02 sweeps 20 ports on three internal hosts in under a "
                 "minute. Nothing succeeds: it is a sweep looking for a way in.",
        "flows": _scan("emp-pc-02", ["db-srv", "file-srv", "it-admin-ws"]) + _normal_work(),
        "data_lost": 0.0,
        "expected": "MONITOR",
        "why": "No successful access and low value at risk: watching costs nothing, "
               "and cutting off an employee on a sweep alone is a false-positive risk.",
    },
    {
        "id": "bruteforce",
        "title": "Password brute force from the IT administrator's workstation",
        "story": "it-admin-ws fires 40 failed MySQL logins at db-srv in five minutes. "
                 "Every single one fails.",
        "flows": [f(10 + i * 7, "it-admin-ws", "db-srv", 3306, "MySQL",
                    out=300, outcome="auth-fail") for i in range(40)] + _normal_work(),
        "data_lost": 0.0,
        "expected": "BLOCK",
        "why": "A real attack that has not succeeded, from a machine the whole IT "
               "department depends on: cut its path, keep the workstation alive.",
    },
    {
        "id": "exfil",
        "title": "Data exfiltration from a compromised laptop",
        "story": "emp-pc-03 reads the database although its role may never touch it, "
                 "then uploads 240 MB to an external address.",
        "flows": ([f(40, "emp-pc-03", "db-srv", 3306, "MySQL", out=2 * MB, back=60 * MB)]
                  + [f(120 + i * 50, "emp-pc-03", "internet", 443, "HTTPS", out=40 * MB)
                     for i in range(6)]
                  + _normal_work()),
        "data_lost": 0.08,
        "expected": "ISOLATE",
        "why": "Data is already leaving and the device is cheap to quarantine: "
               "containment outweighs the cost of cutting one employee off.",
    },
    {
        "id": "backup",
        "title": "Small nightly export from the database",
        "story": "At 02:00 db-srv copies 90 MB to file-srv. The policy allows the "
                 "path, but nothing in the daytime baseline explains traffic at "
                 "that hour, so the monitor raises one weak signal.",
        "flows": [f(64800, "db-srv", "backup-srv", 22, "SSH", out=90 * MB)]
                 + _normal_work(),
        "data_lost": 0.0,
        "expected": "MONITOR",
        "why": "One weak rule, permitted by policy, on a device whose loss is "
               "expensive: the right answer is to watch, not to quarantine a "
               "backup server at 2 a.m.",
    },
    {
        "id": "beacon",
        "title": "Command-and-control beacon from the web server",
        "story": "web-srv opens a small HTTPS session to the same external address "
                 "every 60 seconds, with almost no timing jitter: a classic C2 "
                 "heartbeat from a compromised Internet-facing server.",
        "flows": ([f(60 + i * 60 + (2 if i % 3 else 0), "web-srv", "internet", 443,
                     "HTTPS", out=1400, back=900) for i in range(9)]
                  + _normal_work()),
        "data_lost": 0.02,
        "expected": "BLOCK",
        "why": "A confirmed foothold, but the web server is the company's public "
               "face: cut the command channel and keep the site serving customers.",
    },
    {
        "id": "insider",
        "title": "Out-of-hours access from an HR workstation",
        "story": "At 03:00 hr-pc-01 opens a direct MySQL session to db-srv, which the "
                 "HR role is never allowed to do, pulls 45 MB, and sends 60 MB out to "
                 "the Internet.",
        "flows": ([f(68400, "hr-pc-01", "db-srv", 3306, "MySQL", out=1 * MB, back=45 * MB),
                   f(68900, "hr-pc-01", "internet", 443, "HTTPS", out=60 * MB)]
                  + _normal_work()),
        "data_lost": 0.10,
        "expected": "ISOLATE",
        "why": "Policy violation plus off-hours plus a successful read of the most "
               "sensitive asset: the evidence is strong and the data is the crown jewel.",
    },
    {
        "id": "ransomware",
        "title": "Ransomware spreading over SMB",
        "story": "emp-pc-01 writes 2.4 GB to the file server over SMB in a few "
                 "minutes while probing the rest of the LAN.",
        "flows": (_scan("emp-pc-01", ["db-srv", "it-admin-ws"], t0=0, step=1)
                  + [f(60 + i * 20, "emp-pc-01", "file-srv", 445, "SMB", out=300 * MB)
                     for i in range(8)]
                  + _normal_work()),
        "data_lost": 0.0,
        "expected": "ISOLATE",
        "why": "Active encryption of a shared drive: every minute of delay destroys "
               "more data, so containment wins immediately.",
    },
    {
        "id": "iot-camera",
        "title": "Compromised IP camera talking to a command server",
        "story": "camera-nvr beacons to an external address every 90 seconds and sweeps "
                 "the database server, which the IoT VLAN is not allowed to reach.",
        "flows": ([f(90 + i * 90 + (i % 2), "camera-nvr", "internet", 443, "HTTPS",
                     out=1200, back=800) for i in range(10)]
                  + _scan("camera-nvr", ["db-srv"], t0=30, step=3)
                  + _normal_work()),
        "data_lost": 0.0,
        "expected": "MONITOR",
        "why": "VLAN segmentation kept the camera away from any data, so containment "
               "buys almost nothing: watch it and fix the device later.",
    },
    {
        "id": "db-export",
        "title": "Half a gigabyte leaving the database at 01:30",
        "story": "db-srv uploads 500 MB to an external address in the middle of the "
                 "night. Nothing in the company baseline explains that volume.",
        "flows": [f(63000 + i * 60, "db-srv", "internet", 443, "HTTPS", out=100 * MB)
                  for i in range(5)] + _normal_work(),
        "data_lost": 0.0,
        "expected": "BLOCK",
        "why": "The database is the most expensive machine in the building: cut the "
               "suspicious path and keep the service up, instead of quarantining it.",
    },
]


def by_id(scenario_id):
    for s in SCENARIOS:
        if s["id"] == scenario_id:
            return s
    raise KeyError(f"unknown scenario: {scenario_id}")

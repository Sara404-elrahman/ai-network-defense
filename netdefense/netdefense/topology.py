# Sara Abdelrahman Mohamed
"""The virtual enterprise network the system defends.

A small company network split into four VLANs: a DMZ that faces the Internet,
a user LAN, a data-centre VLAN holding the servers, and an IoT VLAN.  Every
device carries two numbers that the decision engine needs later:

    criticality        how much the business loses if the device goes offline
    data_sensitivity   how much sensitive data the device holds or can reach
"""

from dataclasses import dataclass


@dataclass(frozen=True)
class Device:
    name: str
    ip: str
    kind: str            # workstation | server | gateway | iot
    vlan: str
    role: str            # least-privilege role used by the access policy
    criticality: int     # 1 (trivial) .. 5 (critical)
    data_sensitivity: float   # 0.0 .. 1.0
    services: tuple = ()      # ((port, name), ...)


DEVICES = {
    "vpn-gw": Device("vpn-gw", "10.0.10.1", "gateway", "DMZ", "gateway", 5, 0.10,
                     ((443, "https"), (1194, "openvpn"))),
    "web-srv": Device("web-srv", "10.0.10.10", "server", "DMZ", "web", 4, 0.20,
                      ((80, "http"), (443, "https"))),
    "it-admin-ws": Device("it-admin-ws", "10.0.20.5", "workstation", "LAN", "it-admin", 5, 0.70,
                          ((3389, "rdp"), (22, "ssh"))),
    "emp-pc-01": Device("emp-pc-01", "10.0.20.21", "workstation", "LAN", "employee", 2, 0.15),
    "emp-pc-02": Device("emp-pc-02", "10.0.20.22", "workstation", "LAN", "employee", 2, 0.15),
    "emp-pc-03": Device("emp-pc-03", "10.0.20.23", "workstation", "LAN", "employee", 2, 0.15),
    "fin-pc-01": Device("fin-pc-01", "10.0.20.31", "workstation", "LAN", "finance", 3, 0.50),
    "hr-pc-01": Device("hr-pc-01", "10.0.20.41", "workstation", "LAN", "hr", 3, 0.60),
    "db-srv": Device("db-srv", "10.0.30.10", "server", "DC", "db", 5, 0.95,
                     ((3306, "mysql"),)),
    "file-srv": Device("file-srv", "10.0.30.20", "server", "DC", "file", 4, 0.60,
                       ((445, "smb"),)),
    "backup-srv": Device("backup-srv", "10.0.30.30", "server", "DC", "backup", 3, 0.80,
                         ((22, "ssh"),)),
    "printer": Device("printer", "10.0.40.10", "iot", "IOT", "iot", 1, 0.00,
                      ((9100, "jetdirect"),)),
    "camera-nvr": Device("camera-nvr", "10.0.40.20", "iot", "IOT", "iot", 2, 0.10,
                         ((554, "rtsp"),)),
}

# Least-privilege access policy: which destinations each role may reach at all.
ACCESS_POLICY = {
    "employee": {"vpn-gw", "web-srv", "file-srv", "printer", "emp-pc-01", "emp-pc-02", "emp-pc-03"},
    "finance": {"vpn-gw", "web-srv", "file-srv", "printer", "fin-pc-01"},
    "hr": {"vpn-gw", "web-srv", "file-srv", "printer", "hr-pc-01"},
    "it-admin": set(DEVICES),                       # administrators reach everything
    "web": {"vpn-gw", "db-srv"},                    # the web tier may query the database
    "db": {"backup-srv"},                           # only the backup server may pull from it
    "backup": {"db-srv", "file-srv"},
    "file": {"vpn-gw", "backup-srv"},
    "gateway": set(DEVICES),
    "iot": {"printer", "camera-nvr"},
}

# Subnets, for the network layer of the report and for the packet printer.
SUBNETS = {
    "DMZ": "10.0.10.0/24",
    "LAN": "10.0.20.0/24",
    "DC": "10.0.30.0/24",
    "IOT": "10.0.40.0/24",
}

EXTERNAL = "203.0.113.66"      # Internet address used by the attack scenarios


def device(name):
    return DEVICES[name]


def may_reach(src, dst):
    """True when the access policy lets src talk to dst."""
    if src not in DEVICES or dst not in DEVICES:
        return False
    return dst in ACCESS_POLICY[DEVICES[src].role]


def neighbours(name):
    """Every device this one can reach (used for attacker pivoting)."""
    return {d for d in DEVICES if may_reach(name, d) and d != name}


def data_value(name):
    """How much sensitive data sits behind a device."""
    return DEVICES[name].data_sensitivity


def business_value(name):
    """Business weight of a device, 1..5."""
    return DEVICES[name].criticality

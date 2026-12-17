"""Inventory for the private, rendered operations tools."""
import os

NODES = [
    ("USA-LAX-A1", "192.0.2.231", "id_ed25519", 10828),
    ("NZL-AKL-A1", "192.0.2.233", "freevpn_admin", 10848),
    ("USA-IAD-A1", "192.0.2.232", "freevpn_admin", 10858),
]
PREFERRED = "USA-IAD-A1"
STANDBY = "USA-LAX-A1"


def reader_target():
    """Use a named inventory entry. A role change must be confirmed by the operator."""
    code = os.environ.get("PANAI_PANEL_NODE", PREFERRED)
    if code not in (PREFERRED, STANDBY):
        raise ValueError("PANAI_PANEL_NODE must identify a panel host")
    return next((address, key) for name, address, key, _ in NODES if code == name)


# Run in the same SSH request as the read. A fenced replica can have stale records.
WRITER_CHECK = (
    "test ! -e /root/a1-standby/PRIMARY_FENCED && "
    "test ! -L /root/a1-standby/PRIMARY_FENCED && "
    "systemctl is-active --quiet panai-panel-api || exit 75; "
)

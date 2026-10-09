"""Hold a shared lease for every panel writer on HA-enabled installations."""
import fcntl
import os
from pathlib import Path
import stat

POLICY = Path('/etc/panai-panel/ha-writer-policy.json')
FENCE = Path('/root/a1-standby/PRIMARY_FENCED')
LOCK = Path('/run/lock/panai-panel-writers.lock')


def _authority_guard():
    import panai_ha_state
    panai_ha_state.check_writer_role()


def acquire_writer_lease(policy=POLICY, fence=FENCE, lock=LOCK, authority_guard=None):
    if os.path.lexists(fence):
        raise SystemExit('panel is fenced; writer refused')
    if not os.path.lexists(policy):
        return None  # Existing installations opt in through a protected policy.
    info = policy.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise SystemExit('unsafe HA writer policy; writer refused')
    descriptor = os.open(lock, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    handle = os.fdopen(descriptor, 'a')
    try:
        info = os.fstat(handle.fileno())
        if info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise SystemExit('unsafe writer lock; writer refused')
        fcntl.flock(handle, fcntl.LOCK_SH | fcntl.LOCK_NB)
        if os.path.lexists(fence):
            raise SystemExit('panel became fenced; writer refused')
        try:
            (authority_guard or _authority_guard)()
        except BaseException:
            handle.close()
            raise SystemExit('writer authority not verified; writer refused') from None
    except (BlockingIOError, SystemExit):
        handle.close()
        raise SystemExit('panel stop transaction in progress; writer refused')
    return handle

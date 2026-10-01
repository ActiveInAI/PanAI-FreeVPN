#!/usr/bin/env python3
import json
import os
import stat
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from panai_nodes import public_config

def refresh_metadata(path=Path("/etc/xray-client/config.json")):
    path = Path(path)
    # Protect rewritten credentials even when parsing an incomplete file fails.
    if path.stat().st_mode & 0o777 != 0o600:
        path.chmod(0o600)
    data = json.loads(path.read_text())
    public = path.with_name("public-config.json")
    content = json.dumps(public_config(data), ensure_ascii=False, indent=2) + "\n"
    try:
        current = public.lstat()
    except FileNotFoundError:
        current = None
    trusted = (current is not None and stat.S_ISREG(current.st_mode)
               and current.st_uid == os.geteuid()
               and current.st_mode & 0o777 == 0o644)
    if trusted and public.read_text() == content:
        return
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".public-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
        os.chmod(tmp, 0o644)
        os.replace(tmp, public)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


if __name__ == "__main__":
    refresh_metadata()

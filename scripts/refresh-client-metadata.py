#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from panai_nodes import public_config

path = Path("/etc/xray-client/config.json")
data = json.loads(path.read_text())
if path.stat().st_mode & 0o777 != 0o600:
    path.chmod(0o600)
public = path.with_name("public-config.json")
content = json.dumps(public_config(data), ensure_ascii=False, indent=2) + "\n"
if not public.exists() or public.read_text() != content:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".public-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(content)
        os.chmod(tmp, 0o644)
        os.replace(tmp, public)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

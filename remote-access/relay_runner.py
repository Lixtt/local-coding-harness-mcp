#!/usr/bin/env python3
"""Compatibility wrapper delegating legacy `relay_runner.py` invocations to `tunnel_runner.py`.

Existing systemd units or Windows scheduled tasks pointing at `relay_runner.py` automatically
inherit `tunnel_runner.py`'s unified provider support (`relay.json` fallback -> `vps-ssh`),
zombie `sshd` port-lock self-healing, port-conflict detection, and secret log redaction.
"""
from __future__ import annotations

import sys
from pathlib import Path

RUN_DIR = Path(__file__).resolve().parent
if str(RUN_DIR) not in sys.path:
    sys.path.insert(0, str(RUN_DIR))

from tunnel_runner import main  # noqa: E402


if __name__ == "__main__":
    raise SystemExit(main())

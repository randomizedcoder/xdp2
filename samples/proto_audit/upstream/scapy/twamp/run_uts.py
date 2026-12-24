#!/usr/bin/env python3
"""Kit-local UTscapy driver: registers twamp.py as scapy.contrib.twamp
(exactly what `from scapy.contrib.twamp import ...` resolves to once the
module is merged into the scapy tree), then runs the campaign.

Kit-only helper — not part of the upstream submission.

Usage: python3 run_uts.py
"""

import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

spec = importlib.util.spec_from_file_location(
    "scapy.contrib.twamp", os.path.join(HERE, "twamp.py"))
mod = importlib.util.module_from_spec(spec)
sys.modules["scapy.contrib.twamp"] = mod
spec.loader.exec_module(mod)

from scapy.tools.UTscapy import main  # noqa: E402

sys.argv = ["UTscapy", "-t", os.path.join(HERE, "test", "contrib", "twamp.uts"), "-F"]
sys.exit(main())

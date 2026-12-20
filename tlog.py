"""tlog.py - a small audit log.

Every run appends a timestamped line to data/triad.log, so there's a
record of what was run, against what, and when. Useful as an audit trail
for an assessment and for your project report.
"""
from __future__ import annotations

import logging
import os

LOG_PATH = os.path.join(os.path.dirname(__file__), "data", "triad.log")

_logger: logging.Logger | None = None


def get_logger() -> logging.Logger:
    global _logger
    if _logger is not None:
        return _logger
    os.makedirs(os.path.dirname(LOG_PATH), exist_ok=True)
    lg = logging.getLogger("triad")
    lg.setLevel(logging.INFO)
    lg.propagate = False  # keep audit lines out of the console
    if not lg.handlers:
        h = logging.FileHandler(LOG_PATH)
        h.setFormatter(logging.Formatter("%(asctime)s  %(message)s"))
        lg.addHandler(h)
    _logger = lg
    return lg


def log(message: str) -> None:
    get_logger().info(message)

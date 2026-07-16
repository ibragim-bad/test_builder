#!/usr/bin/env python3
"""Persist a minimally redacted line stream for detached Qwen launch logs."""

from __future__ import annotations

import re
import sys
from pathlib import Path


PATTERNS = [
    (re.compile(r"ghp_[A-Za-z0-9]{20,}"), "ghp_[REDACTED]"),
    (re.compile(r"(?i)(authorization|bearer|password|token|api[_-]?key)([=: ]+)([^\s,;]+)"), r"\1\2[REDACTED]"),
]


def main() -> None:
    path = Path(sys.argv[1])
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        for line in sys.stdin:
            for pattern, replacement in PATTERNS:
                line = pattern.sub(replacement, line)
            handle.write(line)
            handle.flush()


if __name__ == "__main__":
    main()

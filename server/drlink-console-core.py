#!/usr/bin/env python3
"""Console Core process. Reachable only through its private Unix socket."""
from drlink_web_service import core_main

if __name__ == "__main__":
    raise SystemExit(core_main())

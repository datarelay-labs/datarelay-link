"""Builds the JSON egress policy of 2.3 for tests.

2.4 keeps its policy in the control database and only reads this format, so the
functions that edit it live here. ``attach`` puts them into the module under test.
"""
from pathlib import Path


def attach(module):
    source = Path(__file__).with_name("egress_state_functions.py")
    exec(compile(source.read_text(encoding="utf-8"), str(source), "exec"), module.__dict__)
    return module

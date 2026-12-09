"""Independently pinned reference values for a frozen validation run.

Supply these from the reviewed study registration, never from the input being tested.
"""
import os
import re


def study_pins():
    pins = []
    for name, width in (("FIBOLEARN_EXPECTED_FINGERPRINT", 64),
                        ("FIBOLEARN_EXPECTED_METHOD_COMMIT", 40),
                        ("FIBOLEARN_FREEZE_COMMIT", 40)):
        value = os.environ.get(name, "")
        if not re.fullmatch(rf"[0-9a-f]{{{width}}}", value):
            raise ValueError(f"Set {name} to a reviewed {width}-character lowercase hexadecimal pin")
        pins.append(value)
    return tuple(pins)

"""Regression tests for the Pillow CVE-2026-137940 mitigation.

The vulnerable call can kill the interpreter with SIGFPE, so the checks that
touch ImageMath run in a short-lived subprocess. The parent only asserts the
subprocess exits cleanly and reports the controlled exception.
"""
import json
import subprocess
import sys


_SCRIPT = r"""
import json
import struct
import sys

from app.core.pil_guard import ImageMathDisabled, disable_pil_imagemath

assert disable_pil_imagemath() is True
assert disable_pil_imagemath() is True

from PIL import Image, ImageMath

img = Image.frombytes("I", (1, 1), struct.pack("<i", -2147483648))
blocked = []

def expect_blocked(name, fn):
    try:
        fn()
    except ImageMathDisabled:
        blocked.append(name)
    else:
        raise AssertionError(f"{name} was not blocked")

expect_blocked("unsafe_eval", lambda: ImageMath.unsafe_eval("a / -1", a=img))
expect_blocked("lambda_eval", lambda: ImageMath.lambda_eval(lambda args: args["a"] / -1, a=img))
expect_blocked("operand_div", lambda: ImageMath._Operand(img) / -1)
expect_blocked("operand_mod", lambda: ImageMath._Operand(img) % -1)
expect_blocked("imagingmath_binop", lambda: ImageMath._imagingmath.binop(None, None, None, None))

# The PDF path imported by Kraken must still work after the guard.
from app.services.report import generate_report_pdf

pdf = generate_report_pdf({"total_attacks": 1, "top_countries": [], "top_sensors": []}, [])
assert pdf.startswith(b"%PDF"), pdf[:8]
print(json.dumps({"blocked": blocked, "pdf_bytes": len(pdf)}))
"""


def test_pil_imagemath_is_disabled_and_report_pdf_still_works():
    proc = subprocess.run(
        [sys.executable, "-c", _SCRIPT],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, (
        f"subprocess exited {proc.returncode}\nstdout={proc.stdout}\nstderr={proc.stderr}"
    )
    payload = json.loads(proc.stdout.strip().splitlines()[-1])
    assert payload["blocked"] == [
        "unsafe_eval",
        "lambda_eval",
        "operand_div",
        "operand_mod",
        "imagingmath_binop",
    ]
    assert payload["pdf_bytes"] > 100

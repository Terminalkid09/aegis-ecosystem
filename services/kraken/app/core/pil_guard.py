"""Fail-closed guard for Pillow CVE-2026-137940.

Pillow <= 13.0.0 crashes (SIGFPE) when ImageMath divides/modulos a signed
32-bit mode ``I`` value of ``INT32_MIN`` by ``-1``. Kraken never calls
ImageMath (reportlab's PDF path does not reference it either), so the safe
mitigation is to disable the ImageMath entry points before any report code
runs. Any future call fails loudly with a Python exception instead of taking
the worker down.

Keep this module free of heavy imports: it is imported from ``app.main`` and
from the report modules before reportlab.
"""
from __future__ import annotations


class ImageMathDisabled(RuntimeError):
    """Raised when code tries to use the disabled Pillow ImageMath path."""


_MESSAGE = (
    "PIL.ImageMath is disabled by Kraken (CVE-2026-137940 mitigation); "
    "do not evaluate ImageMath expressions in this process"
)

_installed = False


def _blocked(*_args, **_kwargs):
    raise ImageMathDisabled(_MESSAGE)


def disable_pil_imagemath() -> bool:
    """Disable PIL.ImageMath evaluation in this process.

    Returns True when the guard is active (or Pillow is not installed),
    False only if Pillow exposes an unexpected shape. The operation is
    idempotent and safe to call on every import.
    """
    global _installed
    if _installed:
        return True
    try:
        from PIL import ImageMath
    except Exception:
        # Pillow absent: nothing to protect against in this process.
        _installed = True
        return True

    for name in ("unsafe_eval", "lambda_eval", "eval"):
        if hasattr(ImageMath, name):
            setattr(ImageMath, name, _blocked)
    operand = getattr(ImageMath, "_Operand", None)
    if operand is not None:
        operand.apply = _blocked
    # Block direct use of the private C helpers as well.
    imagingmath = getattr(ImageMath, "_imagingmath", None)
    if imagingmath is not None:
        for name in ("binop", "unop"):
            if hasattr(imagingmath, name):
                try:
                    setattr(imagingmath, name, _blocked)
                except (AttributeError, TypeError):
                    pass
    # If none of the expected entry points were present, report failure so
    # the caller/tests can notice a Pillow refactor rather than assume safety.
    has_guard = (
        getattr(ImageMath, "unsafe_eval", None) is _blocked
        or getattr(ImageMath, "lambda_eval", None) is _blocked
        or (operand is not None and getattr(operand, "apply", None) is _blocked)
    )
    _installed = has_guard
    return has_guard

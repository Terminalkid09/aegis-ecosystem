"""Regression: metrics annotations must resolve at runtime on Python 3.11.

The production image uses Python 3.11, which evaluates annotations when a
function is defined. A missing typing import can be hidden by the newer
interpreter used for local unit runs; ``get_type_hints`` checks resolution
explicitly on every interpreter.
"""
from typing import get_type_hints

from app.core import metrics


def test_sensor_telemetry_annotations_resolve():
    hints = get_type_hints(metrics.set_sensor_telemetry)
    assert "last_event_at" in hints
    assert "return" in hints

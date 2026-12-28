from datetime import datetime, timezone
from typing import List

from app.services.pdf_writer import CM, PDFDocument


def generate_report_pdf(stats: dict, events: List[dict]) -> bytes:
    doc = PDFDocument(
        margin_left=2 * CM,
        margin_right=2 * CM,
        margin_top=2 * CM,
        margin_bottom=2 * CM,
        title="Kraken Honeypot Intelligence Report",
    )

    # ── Header ────────────────────────────────────────────────────────────────
    doc.paragraph("🦑  KRAKEN", font_size=26, leading=31, color="#6366f1", bold=True, space_after=4)
    doc.paragraph("Honeypot Intelligence Report", font_size=10, leading=12.5, color="#0f172a", space_after=4)
    doc.paragraph(
        f"Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} UTC",
        font_size=10, leading=12.5, color="#0f172a", space_after=4,
    )
    doc.hr(color="#6366f1", thickness=1, space_after=14)

    # ── Executive summary ─────────────────────────────────────────────────────
    doc.paragraph("Executive Summary", font_size=13, leading=16, color="#0f172a", bold=True,
                  space_before=18, space_after=8)
    top_country = (stats.get("top_countries") or [{}])[0].get("country", "N/A")
    top_sensor = (stats.get("top_sensors") or [{}])[0].get("sensor", "N/A")
    summary = [
        ["Metric", "Value"],
        ["Total Attacks", str(stats.get("total_attacks", 0))],
        ["Attacks Today", str(stats.get("attacks_today", 0))],
        ["Unique Attacker IPs", str(stats.get("unique_ips", 0))],
        ["Top Country", top_country],
        ["Most Targeted Sensor", str(top_sensor).upper()],
    ]
    doc.table(summary, [8 * CM, 8 * CM], header_bg="#6366f1", font_size=9,
              padding_x=5, padding_y=5)
    doc.spacer(12)

    # ── Top countries ─────────────────────────────────────────────────────────
    if stats.get("top_countries"):
        doc.paragraph("Top Attacking Countries", font_size=13, leading=16, color="#0f172a", bold=True,
                      space_before=18, space_after=8)
        rows = [["Country", "Attacks"]] + [
            [c.get("country", ""), str(c.get("count", 0))] for c in stats["top_countries"][:10]
        ]
        doc.table(rows, [10 * CM, 6 * CM], header_bg="#6366f1", font_size=9,
                  padding_x=5, padding_y=5)
        doc.spacer(12)

    # ── Sensor breakdown ──────────────────────────────────────────────────────
    if stats.get("top_sensors"):
        doc.paragraph("Sensor Breakdown", font_size=13, leading=16, color="#0f172a", bold=True,
                      space_before=18, space_after=8)
        rows = [["Sensor", "Attacks"]] + [
            [str(s.get("sensor", "")).upper(), str(s.get("count", 0))] for s in stats["top_sensors"]
        ]
        doc.table(rows, [10 * CM, 6 * CM], header_bg="#6366f1", font_size=9,
                  padding_x=5, padding_y=5)
        doc.spacer(12)

    # ── Recent events ─────────────────────────────────────────────────────────
    doc.paragraph("Recent Attack Events (last 20)", font_size=13, leading=16, color="#0f172a",
                  bold=True, space_before=18, space_after=8)
    if events:
        rows = [["Timestamp", "IP", "Sensor", "Country", "City"]]
        for e in events[:20]:
            rows.append([
                str(e.get("timestamp_start", ""))[:19],
                e.get("attacker_ip", ""),
                str(e.get("sensor_type") or "").upper(),
                e.get("country") or "—",
                e.get("city") or "—",
            ])
        doc.table(rows, [3.8 * CM, 3.5 * CM, 2.5 * CM, 3.5 * CM, 3.5 * CM],
                  header_bg="#6366f1", font_size=9, padding_x=5, padding_y=5)
    else:
        doc.paragraph("No attack events recorded yet.", font_size=10, leading=12.5, color="#0f172a")

    doc.spacer(20)
    doc.hr(color="#6366f1", thickness=1)
    doc.paragraph("Kraken Honeypot System — Confidential Intelligence Report",
                  font_size=10, leading=12.5, color="#0f172a")
    return doc.to_bytes()

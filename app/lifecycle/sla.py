"""Remediation due dates from the ADR-002 composite score.

| Priority | Score (0 to 100) | Due in |
|---|---|---|
| p1 | 70 and above | 7 days |
| p2 | 50 to below 70 | 30 days |
| p3 | 30 to below 50 | 90 days |
| p4 | below 30 | 180 days |

Why these cut points: without an EPSS or KEV signal the composite tops out at 65
(severity 35, criticality 15, exposure 10, data 5), so p1 is reachable only with
exploitation evidence on top of a severe finding. A CVSS 9.8 on a high-criticality
public asset lands near 57, which is p2. Internal, low-criticality or low-severity
work falls under 30. The day counts are the usual 7/30/90/180 remediation policy;
a p1 at 7 days stays inside the shortest deadline CISA sets for KEV entries.
"""

from datetime import datetime, timedelta

BANDS: tuple[tuple[int, str, int], ...] = (
    (7000, "p1", 7),
    (5000, "p2", 30),
    (3000, "p3", 90),
    (0, "p4", 180),
)


def priority(score_bp: int) -> tuple[str, int]:
    for floor, name, days in BANDS:
        if score_bp >= floor:
            return name, days
    return BANDS[-1][1], BANDS[-1][2]


def due_at(score_bp: int, start: datetime) -> datetime:
    return start + timedelta(days=priority(score_bp)[1])

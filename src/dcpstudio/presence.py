"""Presence of a known device in the most recent completed Identify scans.

DCP has no liveness or keep-alive service: an Identify response proves only that
a device answered *that one request*, and silence proves only that this request
was not answered. A lost multicast frame, the wrong NIC, a VLAN boundary, a busy
device and a short timeout all look identical from here.

The discovered-device list is therefore an **observation log**, not a
present-tense inventory. This module keeps that log — nothing is deleted — and
derives one :class:`PresenceRecord` per ``(interface, MAC)`` from the passes the
caller reports. Two kinds of evidence stay separate on purpose:

* only a **complete** Identify-All pass may say that a device did *not* answer
  (:func:`complete_scan`);
* a **targeted** pass (unicast Identify, Identify filter) or a single Get/Signal
  answer may only say that a device *did* answer (:func:`note_observed`).

A device becomes ``absent`` after ``absent_after`` consecutive completed passes
without an answer (default 2), so one lost frame never greys a healthy device.
``missed`` is the in-between state and is reported as such.

Nothing here reads the network, waits, or keeps time: the caller supplies the
pass index and the timestamp. Pure module — no I/O, no Qt, no services. The
operator-visible text lives here with the vocabulary, the same rule as
:mod:`dcpstudio.outcomes`.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum
from typing import Any

from .model import DeviceIdentity, iso_utc

# Completed passes without an answer before a device is reported as absent.
DEFAULT_ABSENT_AFTER = 2

# ``(interface_id, lower-case MAC)`` — the same identity key as the device cache.
PresenceKey = tuple[str, str]


class PresenceState(StrEnum):
    """How a known device stands relative to the last completed scans.

    This is not a request outcome (see :mod:`dcpstudio.outcomes`): it describes
    the *history* of answers, not the result of one transaction.
    """

    OBSERVED = "observed"
    MISSED = "missed"
    ABSENT = "absent"


PRESENCE_STATE_TEXT: dict[PresenceState, str] = {
    PresenceState.OBSERVED: "observed",
    PresenceState.MISSED: "not in last scan",
    PresenceState.ABSENT: "absent",
}


def presence_key(device: DeviceIdentity) -> PresenceKey:
    """Cache key of one device: interface plus lower-case MAC."""
    return (device.interface_id, device.mac.lower())


@dataclass(frozen=True, slots=True)
class PresenceRecord:
    """What the completed passes said about one device.

    ``silent_passes`` counts consecutive completed passes without an answer;
    ``scans_observed`` counts the completed passes that reported the device and
    is 0 when the device has only ever been confirmed by a single request.
    """

    state: PresenceState
    silent_passes: int = 0
    last_seen: datetime | None = None
    last_scan_index: int | None = None
    scans_observed: int = 0

    def text(self, *, absent_after: int = DEFAULT_ABSENT_AFTER) -> str:
        """Full table/CSV phrasing; never claims liveness for a silent device."""
        if self.state is PresenceState.OBSERVED:
            return PRESENCE_STATE_TEXT[PresenceState.OBSERVED]
        if self.state is PresenceState.MISSED:
            return f"not in last scan ({self.silent_passes} of {absent_after})"
        return f"absent in {self.silent_passes} scans"

    def short_text(self, *, absent_after: int = DEFAULT_ABSENT_AFTER) -> str:
        """Compact table cell: ``✓``, ``missed 1/2`` or ``absent 2``.

        The full sentence stays in :meth:`detail` and is shown as the cell
        tooltip, so a narrow column never hides what the symbol means.
        """
        if self.state is PresenceState.OBSERVED:
            return "✓"
        if self.state is PresenceState.MISSED:
            return f"missed {self.silent_passes}/{absent_after}"
        return f"absent {self.silent_passes}"

    def detail(self) -> str:
        """One operator sentence for the details panel and the target notice."""
        seen = iso_utc(self.last_seen) or "no response recorded"
        if self.state is PresenceState.OBSERVED:
            return f"Confirmed reachable · last seen {seen}"
        if self.state is PresenceState.MISSED:
            return (
                f"Not in the last {self.silent_passes} Identify scan(s) · "
                f"last seen {seen}"
            )
        return (
            f"Not in the last {self.silent_passes} Identify scans · last seen {seen}"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "state": str(self.state),
            "text": self.text(),
            "short_text": self.short_text(),
            "detail": self.detail(),
            "silent_passes": self.silent_passes,
            "last_seen": iso_utc(self.last_seen),
            "last_scan_index": self.last_scan_index,
            "scans_observed": self.scans_observed,
        }


def presence_text(record: PresenceRecord | None) -> str:
    """Full table/CSV text for an optional record.

    A device without a record is one that the first pass that produced it
    reported, so ``observed`` is the honest default rather than a blank cell.
    """
    if record is None:
        return PRESENCE_STATE_TEXT[PresenceState.OBSERVED]
    return record.text()


def presence_short_text(record: PresenceRecord | None) -> str:
    """Compact cell text for an optional record (``✓`` when none was recorded)."""
    if record is None:
        return "✓"
    return record.short_text()


def presence_of(
    presence: Mapping[PresenceKey, PresenceRecord] | None,
    device: DeviceIdentity,
) -> PresenceRecord | None:
    """The record for ``device`` in a presence mapping, if any."""
    if presence is None:
        return None
    return presence.get(presence_key(device))


def note_observed(
    previous: Mapping[PresenceKey, PresenceRecord],
    devices: Iterable[DeviceIdentity],
    *,
    timestamp: datetime | None = None,
) -> dict[PresenceKey, PresenceRecord]:
    """Record that the given devices answered; say nothing about the others.

    Used for targeted Identify passes (unicast, Identify filter) and for single
    Get/Signal answers: those prove presence but cannot show that a device is
    gone, so no silent counter is touched.
    """
    result = dict(previous)
    for device in devices:
        key = presence_key(device)
        old = result.get(key)
        result[key] = PresenceRecord(
            state=PresenceState.OBSERVED,
            silent_passes=0,
            last_seen=device.last_seen or timestamp or (old.last_seen if old else None),
            last_scan_index=old.last_scan_index if old else None,
            scans_observed=old.scans_observed if old else 0,
        )
    return result


def complete_scan(
    previous: Mapping[PresenceKey, PresenceRecord],
    devices: Iterable[DeviceIdentity],
    *,
    interface_id: str,
    scan_index: int,
    absent_after: int = DEFAULT_ABSENT_AFTER,
) -> dict[PresenceKey, PresenceRecord]:
    """Fold one answered Identify-All pass into the presence mapping.

    Devices of ``interface_id`` that did not answer gain a silent pass; at
    ``absent_after`` consecutive silent passes they are reported ``absent``.
    Records of other interfaces are returned unchanged, and nothing is removed.
    """
    answered = {presence_key(device): device for device in devices}
    result: dict[PresenceKey, PresenceRecord] = {}
    for key, record in previous.items():
        if key[0] != interface_id:
            result[key] = record
            continue
        device = answered.get(key)
        if device is not None:
            result[key] = PresenceRecord(
                state=PresenceState.OBSERVED,
                silent_passes=0,
                last_seen=device.last_seen or record.last_seen,
                last_scan_index=scan_index,
                scans_observed=record.scans_observed + 1,
            )
            continue
        silent = record.silent_passes + 1
        result[key] = replace(
            record,
            state=(
                PresenceState.ABSENT
                if silent >= absent_after
                else PresenceState.MISSED
            ),
            silent_passes=silent,
        )
    for key, device in answered.items():
        if key[0] != interface_id or key in result:
            continue
        result[key] = PresenceRecord(
            state=PresenceState.OBSERVED,
            silent_passes=0,
            last_seen=device.last_seen,
            last_scan_index=scan_index,
            scans_observed=1,
        )
    return result


def state_counts(
    presence: Mapping[PresenceKey, PresenceRecord],
    *,
    interface_id: str | None = None,
) -> dict[PresenceState, int]:
    """Number of devices per state, optionally for one interface."""
    counts = {state: 0 for state in PresenceState}
    for (record_interface, _mac), record in presence.items():
        if interface_id is not None and record_interface != interface_id:
            continue
        counts[record.state] += 1
    return counts

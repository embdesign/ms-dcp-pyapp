"""Tests for the pure presence vocabulary and its derivation.

Presence answers "did the completed Identify scans report this device?", which
is a different question from any single request outcome. These tests pin the
safety-relevant rules: one silent pass is not absence, a targeted pass can only
confirm presence, and nothing is ever removed.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from dcpstudio.model import DeviceIdentity
from dcpstudio.presence import (
    DEFAULT_ABSENT_AFTER,
    PresenceState,
    complete_scan,
    note_observed,
    presence_key,
    presence_of,
    presence_short_text,
    presence_text,
    state_counts,
)

NOW = datetime(2026, 11, 25, 10, 0, 0, tzinfo=UTC)


def _device(
    mac: str,
    *,
    interface: str = "eth0",
    seen: datetime = NOW,
    name: str | None = None,
) -> DeviceIdentity:
    return DeviceIdentity(
        interface_id=interface,
        mac=mac,
        first_seen=seen,
        last_seen=seen,
        name_of_station=name,
    )


CONVEYOR = _device("02:00:00:00:00:11", name="line-01.conveyor")
ROBOT = _device("02:00:00:00:00:12", name="line-01.robot")


def _first_scan() -> dict:
    return complete_scan(
        {}, [CONVEYOR, ROBOT], interface_id="eth0", scan_index=1
    )


def test_first_complete_scan_reports_every_device_observed():
    presence = _first_scan()
    assert len(presence) == 2
    assert presence[presence_key(CONVEYOR)].state is PresenceState.OBSERVED
    assert presence[presence_key(CONVEYOR)].scans_observed == 1
    assert presence[presence_key(CONVEYOR)].last_scan_index == 1


def test_one_silent_pass_is_missed_not_absent():
    presence = complete_scan(
        _first_scan(), [ROBOT], interface_id="eth0", scan_index=2
    )
    record = presence[presence_key(CONVEYOR)]
    assert record.state is PresenceState.MISSED
    assert record.silent_passes == 1
    assert record.text() == f"not in last scan (1 of {DEFAULT_ABSENT_AFTER})"


def test_absent_after_the_configured_number_of_silent_passes():
    presence = _first_scan()
    for index in range(2, 2 + DEFAULT_ABSENT_AFTER):
        presence = complete_scan(
            presence, [ROBOT], interface_id="eth0", scan_index=index
        )
    record = presence[presence_key(CONVEYOR)]
    assert record.state is PresenceState.ABSENT
    assert record.silent_passes == DEFAULT_ABSENT_AFTER
    assert record.text() == f"absent in {DEFAULT_ABSENT_AFTER} scans"


def test_answering_again_clears_the_silent_counter():
    presence = _first_scan()
    for index in range(2, 4):
        presence = complete_scan(
            presence, [ROBOT], interface_id="eth0", scan_index=index
        )
    assert presence[presence_key(CONVEYOR)].state is PresenceState.ABSENT
    presence = complete_scan(
        presence, [CONVEYOR, ROBOT], interface_id="eth0", scan_index=4
    )
    record = presence[presence_key(CONVEYOR)]
    assert record.state is PresenceState.OBSERVED
    assert record.silent_passes == 0
    assert record.scans_observed == 2


def test_targeted_probe_never_marks_other_devices():
    # A unicast Identify or an Identify filter can only confirm presence.
    presence = note_observed(_first_scan(), [ROBOT])
    assert presence[presence_key(CONVEYOR)].state is PresenceState.OBSERVED
    assert presence[presence_key(CONVEYOR)].silent_passes == 0


def test_single_observation_confirms_an_absent_device_without_a_scan():
    presence = _first_scan()
    for index in range(2, 2 + DEFAULT_ABSENT_AFTER):
        presence = complete_scan(
            presence, [ROBOT], interface_id="eth0", scan_index=index
        )
    presence = note_observed(
        presence, [_device(CONVEYOR.mac, seen=NOW + timedelta(seconds=30))]
    )
    record = presence[presence_key(CONVEYOR)]
    assert record.state is PresenceState.OBSERVED
    assert record.silent_passes == 0
    # A single answer is not a completed scan, so the scan counters stay.
    assert record.last_scan_index == 1


def test_records_of_other_interfaces_are_untouched():
    presence = _first_scan()
    other = _device("02:00:00:00:00:21", interface="eth1")
    presence = note_observed(presence, [other])
    presence = complete_scan(
        presence, [ROBOT], interface_id="eth0", scan_index=2
    )
    assert presence[presence_key(other)].state is PresenceState.OBSERVED
    assert presence[presence_key(other)].silent_passes == 0


def test_new_device_in_a_later_scan_is_observed_with_one_scan():
    newcomer = _device("02:00:00:00:00:13")
    presence = complete_scan(
        _first_scan(),
        [CONVEYOR, ROBOT, newcomer],
        interface_id="eth0",
        scan_index=2,
    )
    record = presence[presence_key(newcomer)]
    assert record.state is PresenceState.OBSERVED
    assert record.scans_observed == 1
    assert record.last_scan_index == 2


def test_silence_never_removes_a_device_from_the_log():
    presence = _first_scan()
    for index in range(2, 12):
        presence = complete_scan(
            presence, [], interface_id="eth0", scan_index=index
        )
    assert set(presence) == {presence_key(CONVEYOR), presence_key(ROBOT)}
    assert all(
        record.state is PresenceState.ABSENT for record in presence.values()
    )


def test_detail_text_never_claims_liveness():
    presence = _first_scan()
    presence = complete_scan(
        presence, [ROBOT], interface_id="eth0", scan_index=2
    )
    detail = presence[presence_key(CONVEYOR)].detail()
    assert detail.startswith("Not in the last 1 Identify scan(s)")
    assert NOW.isoformat()[:10] in detail
    observed = presence[presence_key(ROBOT)].detail()
    assert observed.startswith("Confirmed reachable")


def test_state_counts_can_be_scoped_to_one_interface():
    presence = _first_scan()
    presence = note_observed(presence, [_device("02:00:00:00:00:21", interface="eth1")])
    counts = state_counts(presence, interface_id="eth0")
    assert counts[PresenceState.OBSERVED] == 2
    assert counts[PresenceState.ABSENT] == 0
    assert sum(state_counts(presence).values()) == 3


def test_presence_key_and_lookup_ignore_mac_case():
    upper = _device("02:00:00:00:00:AA")
    presence = note_observed({}, [upper])
    lower = _device("02:00:00:00:00:aa")
    assert presence_key(upper) == presence_key(lower)
    assert presence_of(presence, lower) is not None
    assert presence_of(None, lower) is None


def test_missing_record_reads_as_observed():
    # A row that exists only because one pass reported it was observed.
    assert presence_text(None) == "observed"


def test_record_serializes_state_text_and_detail():
    record = _first_scan()[presence_key(CONVEYOR)]
    payload = record.to_dict()
    assert payload["state"] == "observed"
    assert payload["text"] == "observed"
    assert payload["short_text"] == "✓"
    assert payload["silent_passes"] == 0
    assert payload["last_seen"].endswith("Z")
    assert payload["scans_observed"] == 1


def test_short_text_is_compact_and_matches_the_state():
    presence = _first_scan()
    assert presence[presence_key(CONVEYOR)].short_text() == "✓"
    presence = complete_scan(
        presence, [ROBOT], interface_id="eth0", scan_index=2
    )
    assert presence[presence_key(CONVEYOR)].short_text() == (
        f"missed 1/{DEFAULT_ABSENT_AFTER}"
    )
    for index in range(3, 3 + DEFAULT_ABSENT_AFTER):
        presence = complete_scan(
            presence, [ROBOT], interface_id="eth0", scan_index=index
        )
    assert presence[presence_key(CONVEYOR)].short_text() == (
        f"absent {DEFAULT_ABSENT_AFTER + 1}"
    )
    # The full sentence for the tooltip is unchanged and still names the scans.
    assert "Identify scans" in presence[presence_key(CONVEYOR)].detail()
    assert presence_short_text(None) == "✓"

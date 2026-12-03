"""REL-9: the pinned release's image digest is pushable, and only in its exact shape.

The dashboard reads the digest of CI's :<sha> image from the registry when it pins
a release and pushes "<sha>@sha256:<hex>" as update_image_digest. The host scripts
use it only for that commit (lib/update-common.sh pinned_digest_for, exercised end
to end in test_update_gate.py). Here: the check-in maps it to the env file in that
exact shape and clears anything else, and main's tip is reported only as a full
commit hash.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from collector import checkin

SHA = "a" * 40
DIGEST = "sha256:" + "b" * 64


def _apply(data: dict, monkeypatch) -> dict:
    writes: list[tuple[Path, dict]] = []
    monkeypatch.setattr(
        checkin, "_update_env_file", lambda path, mapping: writes.append((path, mapping))
    )
    monkeypatch.setattr(
        checkin,
        "get_settings",
        lambda: SimpleNamespace(capture_interval=900, rescan_interval=3600, capture_seconds=120),
    )
    checkin._apply_config(data)
    return writes[0][1] if writes else {}


def test_a_well_formed_release_digest_reaches_the_env_file(monkeypatch):
    m = _apply({"update_image_digest": f"{SHA}@{DIGEST}"}, monkeypatch)
    assert m["NETMON_UPDATE_IMAGE_DIGEST"] == f"{SHA}@{DIGEST}"


def test_upper_case_and_surrounding_space_are_normalised(monkeypatch):
    m = _apply({"update_image_digest": f"  {SHA.upper()}@{DIGEST.upper()} "}, monkeypatch)
    assert m["NETMON_UPDATE_IMAGE_DIGEST"] == f"{SHA}@{DIGEST}"


def test_anything_else_clears_it(monkeypatch):
    for bad in (
        DIGEST,                                  # no commit
        f"{SHA[:12]}@{DIGEST}",                  # short commit
        f"{SHA}@sha256:{'b' * 63}",              # short digest
        f"{SHA}@{DIGEST}\nNETMON_X=1",           # an injected line
        f"{SHA}@{DIGEST} ; rm -rf /",
        None,
        "",
    ):
        m = _apply({"update_image_digest": bad}, monkeypatch)
        assert m["NETMON_UPDATE_IMAGE_DIGEST"] == "", bad


def test_a_push_without_the_key_leaves_the_env_alone(monkeypatch):
    m = _apply({"update_ref": SHA}, monkeypatch)
    assert "NETMON_UPDATE_IMAGE_DIGEST" not in m


def test_main_tip_is_reported_only_as_a_full_hash(monkeypatch, tmp_path):
    f = tmp_path / "main-tip"
    real = Path

    def fake_path(p, *a):
        return f if str(p) == "/var/lib/netmon/main-tip" else real(p, *a)

    monkeypatch.setattr(checkin, "Path", fake_path)
    f.write_text(SHA + "\n")
    assert checkin._main_tip() == SHA
    f.write_text("not-a-sha\n")
    assert checkin._main_tip() is None
    f.unlink()
    assert checkin._main_tip() is None

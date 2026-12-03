"""Encrypted data appended to a PE as text must be reported (its entropy looks harmless)."""
import base64
import random

import pytest

from analyzers import binary


class _FakePE:
    def __init__(self, data):
        self.__data__ = data

    def get_overlay_data_start_offset(self):
        return 4


RANDOM = random.Random(1).randbytes(40000)


@pytest.mark.parametrize("overlay, label", [
    (RANDOM.hex().encode() + b"\r\nend", "hex"),
    (base64.b64encode(RANDOM), "base64"),
    ((b"plain text " * 4000).hex().encode(), None),  # encoded but not encrypted
    (RANDOM, None),                                  # raw overlay: container/installer handling
    (RANDOM[:2000].hex().encode(), None),            # too short
])
def test_encoded_encrypted_overlay(overlay, label):
    found = binary.encoded_overlay_findings(_FakePE(b"MZ\x00\x00" + overlay))
    assert [f.kind for f in found] == (["encrypted_payload"] if label else [])
    if label:
        assert found[0].source == "overlay" and found[0].value.startswith(label)


def test_missing_pe_is_ignored():
    assert binary.encoded_overlay_findings(None) == []

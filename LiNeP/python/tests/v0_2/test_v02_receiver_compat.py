"""Receiver contract against literal wire fixtures, independent of encode_capabilities.

A CHAT/EMBED consumer must read the complete aggregate without advertising or
executing DECISION. Pre-#28 (four bools), current layout, positional tails and
the leased TrunkSession must coexist in the same distributable.
"""
import struct
import pytest
from linep.v0_2 import (
    RuntimeProfile, decode_capabilities, TrunkSession, Sl1Credentials,
)
from linep.v0_2.client import LiNePClient

def string(value):
    raw = value.encode("utf-8")
    return struct.pack("<H", len(raw)) + raw

def caps_wire(five=True, tail="decision", bad_count=False):
    # Header/body formats are pinned to the reference wire, not SDK encoders.
    payload = struct.pack("<H", 5) + bytes([1, 2, 3, 4, 5])
    payload += struct.pack("<II", 8192, 512) + bytes([1, 1, 0, 1])
    if five:
        payload += bytes([1])
    payload += struct.pack("<H", 1) + string("chat-model")
    payload += struct.pack("<H", 0)  # no embedding descriptors
    if tail in ("vision", "both"):
        payload += struct.pack("<H", 1)
        payload += string("vision-model") + string("r1") + string("coco80-v1")
        payload += struct.pack("<BIH", 1, 100, 0)
    elif tail in ("decision", "bad-count"):
        payload += struct.pack("<H", 0)  # Pfad A: vision placeholder mandatory
    if tail in ("decision", "both", "bad-count"):
        payload += struct.pack("<H", 1025 if bad_count else 1)
        if not bad_count:
            payload += string("d1-model") + string("r1") + string("choice")
    return struct.pack("<IBBBBQQII", 0x504E4C32, 0, 2, 4, 0, 0, 0, 0, len(payload)) + payload

@pytest.mark.parametrize("five", [False, True], ids=["legacy4", "current5"])
@pytest.mark.parametrize("tail", ["none", "vision", "decision", "both"])
def test_chat_embed_can_discover_aggregate_caps(five, tail):
    raw = caps_wire(five, tail)
    caps = decode_capabilities(raw)
    assert caps is not None
    d = caps.descriptor
    assert d.supported_profiles == [RuntimeProfile(i) for i in range(1, 6)]
    assert d.supported_models == ["chat-model"]
    assert d.supports_structured_messages is five
    assert len(d.supported_vision_models) == int(tail in ("vision", "both"))
    assert len(d.supported_decision_models) == int(tail in ("decision", "both"))
    # SDK query path consumes bytes from transport, not mocked descriptors.
    client = LiNePClient("127.0.0.1", 1)
    client.is_connected = lambda: True
    sent = []
    client._send_all = sent.append
    client._recv_envelope = lambda: raw
    assert client.query_capabilities().descriptor == d
    query = decode_capabilities(sent[0]).descriptor
    assert query.supported_profiles == []
    assert query.supported_decision_models == []  # receiving is not advertising

@pytest.mark.parametrize("five", [False, True])
def test_bad_counts_truncation_and_trailing_bytes_fail_closed(five):
    assert decode_capabilities(caps_wire(five, "bad-count", True)) is None
    raw = caps_wire(five)
    for cut in [1, 20, 31, len(raw)-1]:
        assert decode_capabilities(raw[:cut]) is None
    assert decode_capabilities(raw + b"junk") is None
    payload_junk = bytearray(raw + b"junk")
    struct.pack_into("<I", payload_junk, 28, len(payload_junk)-32)
    assert decode_capabilities(bytes(payload_junk)) is None

def test_packaged_sdk_retains_trunk_lease_api():
    assert callable(TrunkSession.connect)
    assert callable(TrunkSession.embed)
    assert Sl1Credentials.__module__ == "linep.v0_2.trunk"

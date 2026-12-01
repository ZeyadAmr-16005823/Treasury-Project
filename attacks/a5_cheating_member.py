"""A5: a cheating member submits a corrupted decryption share.

The attack itself is one operation: take an honest share ``d_i`` (already a group
element) and multiply it by the generator.

    d_i' = d_i * g mod p

The corrupted share is still a valid group element, so it cannot be rejected by
format checks; only the Chaum-Pedersen proof binds ``d_i`` to the committed
share key ``h_i``. The demonstration in this module sends ``d_3 * g`` for M3
with the proof omitted, first against the secure server (rejected) and then
against ``--weak no-proof`` (accepted, vault will not open).
"""
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from treasury.group import G, P
from treasury.sharing import hex_element


def corrupt_share_body(body: dict, *, p: int = P, g: int = G) -> dict:
    """Return ``d * g mod p`` with no proof, leaving the input body unchanged."""
    if not isinstance(body, dict) or not isinstance(body.get("d"), str):
        raise ValueError("open-share body must contain a hex d value")
    try:
        d_i = int(body["d"], 16)
    except ValueError as exc:
        raise ValueError("open-share d value is not valid hex") from exc
    forged = dict(body)
    forged["d"] = hex_element(d_i * g % p)
    forged.pop("proof", None)
    return forged

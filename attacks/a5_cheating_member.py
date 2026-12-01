"""A5: a cheating member submits a corrupted decryption share.

The attack itself is one operation: take an honest share ``d_i`` (already a group
element) and multiply it by the generator.

    d_i' = d_i * g mod p

The corrupted share is still a valid group element, so it cannot be rejected by
format checks; only the Chaum-Pedersen proof binds ``d_i`` to the committed
share key ``h_i``. This module sends ``d_3 * g`` for M3 with the proof omitted,
first against the secure server (rejected) and then against ``--weak no-proof``
(accepted, vault will not open).

The demonstration is self-contained in a temporary directory and uses the real
founder, member and server-side opening code. It never reads ``runtime/data``.

Run from the repository root with either:

    python -m attacks.a5_cheating_member
    python attacks/a5_cheating_member.py
"""
import argparse
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from treasury import founder, member
from treasury.crypto_utils import load_public_key
from treasury.group import G, P
from treasury.logging_utils import get_logger
from treasury.server import (OPEN_OP, RequestRejected, ServerPaths, VaultOpening,
                             init_identity as init_server_identity)
from treasury.sharing import hex_element

CHEATER = "M3"
HONEST = ("M1", "M2", "M4")


@dataclass(frozen=True)
class World:
    """Temporary founder, member and vault state used by the demo."""
    data_dir: Path
    founder_public_key: object


@dataclass(frozen=True)
class DemoOutcome:
    mode: str
    status: str
    used: tuple[int, ...]
    opened: bool
    plaintext_ok: bool
    rejected: str = ""
    detail: str = ""


@contextmanager
def temporary_data_dir(root: Path) -> Iterator[Path]:
    """Point the founder and member modules at ``root``, restoring them after."""
    root = Path(root)
    changes = [
        (member, "DATA_DIR", root),
        (founder, "DATA_DIR", root),
        (founder, "FOUNDER_DIR", root / "founder"),
        (founder, "FOUNDER_PRIVATE", root / "founder" / "founder_private.pem"),
        (founder, "FOUNDER_PUBLIC", root / "founder.pub"),
        (founder, "VAULT_DIR", root / "vault"),
        (founder, "GENERATIONS_DIR", root / "vault" / "generations"),
        (founder, "CURRENT_FILE", root / "vault" / "current.json"),
        (founder, "REQUESTS_DIR", root / "requests"),
        (founder, "CERTS_DIR", root / "certs"),
    ]
    saved = [(module, attribute, getattr(module, attribute))
             for module, attribute, _ in changes]
    for module, attribute, value in changes:
        setattr(module, attribute, value)
    try:
        yield root
    finally:
        for module, attribute, value in reversed(saved):
            setattr(module, attribute, value)


def setup_world(data_dir: Path, log) -> World:
    """Create temporary identities and a real 3-of-5 vault generation."""
    data_dir = Path(data_dir)
    paths = ServerPaths(data_dir)
    init_server_identity(paths, log)
    for name in member.MEMBER_NAMES:
        member.init_identity(name, log)
    founder.setup_ca(log)
    founder.sign_certificates(log)
    founder.setup_vault(log)
    public_key = load_public_key(founder.FOUNDER_PUBLIC.read_text(encoding="ascii"))
    return World(data_dir, public_key)


def honest_body(name: str) -> dict:
    """Build the real member-side ``open-share`` body for ``name``."""
    return member.build_open_share_body(member.load_identity(name))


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


def _handle(opening: VaultOpening, name: str, body: dict, log) -> dict:
    return opening.handle(name, {"op": OPEN_OP, "body": body}, log)


def _outcome(mode: str, reply: dict, opening: VaultOpening) -> DemoOutcome:
    opened = reply.get("status") == "opened" and opening.last_opened is not None
    plaintext_ok = bool(opened and opening.last_opened[1] == founder.VAULT_PLAINTEXT)
    return DemoOutcome(mode, str(reply.get("status", "")),
                       tuple(reply.get("used", ())), opened, plaintext_ok,
                       detail=str(reply.get("detail", "")))


def run_secure_demo(world: World, log) -> DemoOutcome:
    """Secure server: reject the forged share, then open with honest members."""
    opening = VaultOpening(world.founder_public_key, world.data_dir, weak=set())
    for name in HONEST[:2]:
        _handle(opening, name, honest_body(name), log)

    forged = corrupt_share_body(honest_body(CHEATER))
    try:
        _handle(opening, CHEATER, forged, log)
    except RequestRejected as exc:
        rejected = str(exc)
    else:
        raise RuntimeError("secure server accepted a share without a proof")

    reply = _handle(opening, HONEST[2], honest_body(HONEST[2]), log)
    outcome = _outcome("secure", reply, opening)
    return DemoOutcome(outcome.mode, outcome.status, outcome.used, outcome.opened,
                       outcome.plaintext_ok, rejected=rejected, detail=outcome.detail)


def run_weak_demo(world: World, log) -> DemoOutcome:
    """``--weak no-proof`` server: accept the forged share; opening must fail."""
    opening = VaultOpening(world.founder_public_key, world.data_dir, weak={"no-proof"})
    replies = [_handle(opening, CHEATER, corrupt_share_body(honest_body(CHEATER)), log)]
    for name in HONEST[:2]:
        replies.append(_handle(opening, name, honest_body(name), log))
    return _outcome("weak-no-proof", replies[-1], opening)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="A5 corrupted decryption-share attack")
    parser.parse_args(argv)
    log = get_logger("a5")

    with tempfile.TemporaryDirectory(prefix="a5-demo-") as tmp:
        with temporary_data_dir(Path(tmp)):
            world = setup_world(Path(tmp), log)
            log.info("A5: M3 submits d_3*g without its Chaum-Pedersen proof")

            secure = run_secure_demo(world, log)
            log.info("SECURE: forged share rejected (%s)", secure.rejected)
            log.info("SECURE: vault status=%s used=%s plaintext=%s",
                     secure.status, list(secure.used),
                     "RECOVERED" if secure.plaintext_ok else "WRONG")

            weak = run_weak_demo(world, log)
            log.info("WEAK no-proof: forged share accepted; opening status=%s used=%s",
                     weak.status, list(weak.used))
            log.info("WEAK no-proof: %s", weak.detail or "no detail")
            log.info("SUMMARY: secure attack blocked=%s | weak vault opened=%s",
                     bool(secure.rejected) and secure.plaintext_ok, weak.opened)
            return 0 if secure.plaintext_ok and not weak.opened else 1


if __name__ == "__main__":
    sys.exit(main())

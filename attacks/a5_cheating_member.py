"""A5: a cheating member submits a corrupted decryption share.

The attack itself is one operation: take an honest share ``d_i`` (already a group
element) and multiply it by the generator.

    d_i' = d_i * g mod p

The corrupted share is still a valid group element, so it cannot be rejected by
format checks; only the Chaum-Pedersen proof binds ``d_i`` to the committed
share key ``h_i``. This module sends ``d_3 * g`` for M3 with the proof omitted.

Two modes:

* ``--live`` (the graded four-step demonstration) acts as M3 and sends the forged
  share to a running ``python -m treasury.server`` over the normal M1 secure
  channel, login and signed request. Run it against the secure server first
  (rejected) and then against ``--weak no-proof`` (accepted, vault fails).
* no ``--live`` is a self-contained offline simulation in a temporary directory
  that uses the real founder, member and server-side opening code. It never
  reads or writes ``runtime/data`` and is what the unit tests exercise.

Run from the repository root, for example:

    python -m attacks.a5_cheating_member --live --expect secure
    python -m attacks.a5_cheating_member --live --expect weak
    python -m attacks.a5_cheating_member            # offline simulation
"""
import argparse
import socket
import sys
import tempfile
from contextlib import closing, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Iterator

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from treasury import founder, member
from treasury.config import HOST, SERVER_PORT, SOCKET_TIMEOUT_SECONDS
from treasury.crypto_utils import load_public_key
from treasury.group import G, P
from treasury.handshake import client_handshake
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


@dataclass(frozen=True)
class LiveOutcome:
    """Result of sending the forged share to a running treasury server."""
    expect: str
    accepted: bool
    rejected: str = ""
    status: str = ""
    used: tuple[int, ...] = ()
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


def _prefix(value: str) -> str:
    return value[:8] if isinstance(value, str) else str(value)[:8]


def _log_forgery(log, honest: dict, forged: dict) -> None:
    """Show what the cheating member computes and sends (no private values)."""
    index = honest.get("index", "i")
    log.info("A5: honest d_%s = %s...", index, _prefix(honest.get("d", "")))
    log.info("A5: forged d_%s' = d_%s * g mod p = %s...; proof field omitted",
             index, index, _prefix(forged.get("d", "")))


def _without_proof(body: dict) -> dict:
    """Return a copy of an ``open-share`` body with the proof removed."""
    stripped = dict(body)
    stripped.pop("proof", None)
    return stripped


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

    honest = honest_body(CHEATER)
    forged = corrupt_share_body(honest)
    _log_forgery(log, honest, forged)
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
    """``--weak no-proof`` server: accept the forged share; opening must fail.

    In this weak mode members are allowed to send ``d_i`` without a proof, so the
    honest shares are stripped too: the demo matches the stated scenario.
    """
    opening = VaultOpening(world.founder_public_key, world.data_dir, weak={"no-proof"})
    honest = honest_body(CHEATER)
    forged = corrupt_share_body(honest)
    _log_forgery(log, honest, forged)
    replies = [_handle(opening, CHEATER, forged, log)]
    for name in HONEST[:2]:
        replies.append(_handle(opening, name, _without_proof(honest_body(name)), log))
    return _outcome("weak-no-proof", replies[-1], opening)


def run_live_demo(log, *, host: str = HOST, port: int = SERVER_PORT,
                  expect: str = "secure", name: str = CHEATER,
                  timeout: float = SOCKET_TIMEOUT_SECONDS) -> LiveOutcome:
    """Send the forged share to a running ``treasury.server`` as ``name``.

    Only this member's identity, login secret and private share file are read;
    the honest members must be run separately as their own programs. The share
    travels through the normal M1 handshake, login and signed request inside the
    AES-GCM channel, exactly like an honest ``--open`` session.
    """
    if expect not in ("secure", "weak"):
        raise ValueError("expect must be 'secure' or 'weak'")
    identity = member.load_identity(name)
    honest = member.build_open_share_body(identity, log=log)  # reads only this member's share
    forged = corrupt_share_body(honest)
    _log_forgery(log, honest, forged)
    log.info("A5: connecting to %s:%d as %s (expecting %s server)", host, port, name, expect)

    try:
        with closing(socket.create_connection((host, port), timeout=timeout)) as sock:
            sock.settimeout(timeout)
            reply = member.run_session(
                sock, identity, log, handshake=client_handshake,
                requests=[(OPEN_OP, forged)])[0]
    except member.MemberError as exc:
        rejected = str(exc)
        log.info("A5: server rejected the forged share: %s", rejected)
        if expect == "secure":
            if "proof" not in rejected.lower():
                raise RuntimeError(
                    f"forged share rejected for an unexpected reason: {rejected}") from exc
            return LiveOutcome(expect, accepted=False, rejected=rejected)
        raise RuntimeError(
            "weak server rejected the forged share; start it with --weak no-proof "
            f"({rejected})") from exc

    status = str(reply.get("status", ""))
    used = tuple(reply.get("used", ()))
    detail = str(reply.get("detail", ""))
    log.info("A5: server reply: status=%s used=%s detail=%s",
             status, list(used), detail or "-")
    accepted = status.startswith("waiting") or status == "failed"
    if expect == "weak":
        if not accepted:
            raise RuntimeError(
                f"weak server did not accept the forged share (status={status!r})")
        return LiveOutcome(expect, accepted=True, status=status, used=used, detail=detail)
    raise RuntimeError(
        "secure server accepted a share without a proof "
        f"(status={status!r}); was it started with --weak no-proof?")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="A5 corrupted decryption-share attack")
    parser.add_argument("--live", action="store_true",
                        help="act as a member against a running treasury.server")
    parser.add_argument("--host", default=HOST, help="server host for --live")
    parser.add_argument("--port", type=int, default=SERVER_PORT, help="server port for --live")
    parser.add_argument("--expect", choices=("secure", "weak"), default="secure",
                        help="expected server mode for --live (default: secure)")
    parser.add_argument("--name", default=CHEATER, choices=member.MEMBER_NAMES,
                        help="member identity to act as (default: M3)")
    parser.add_argument("--timeout", type=float, default=SOCKET_TIMEOUT_SECONDS,
                        help="socket timeout in seconds for --live")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    log = get_logger("a5")

    if args.live:
        try:
            outcome = run_live_demo(log, host=args.host, port=args.port,
                                    expect=args.expect, name=args.name,
                                    timeout=args.timeout)
        except (member.MemberError, member.OpeningError, member.ChannelError,
                member.ProtocolError, OSError, RuntimeError, ValueError) as exc:
            log.error("A5 live attack did not reach the expected outcome: %s", exc)
            return 1
        if outcome.expect == "secure":
            log.info("SUMMARY: secure server rejected the forged share from %s", args.name)
        else:
            log.info("SUMMARY: weak no-proof server accepted the forged share from %s "
                     "(status=%s used=%s); run M1 and M2 to finish the round",
                     args.name, outcome.status, list(outcome.used))
        return 0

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

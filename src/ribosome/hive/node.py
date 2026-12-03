"""Hive node: asyncio TCP server and client in a background thread (ADR-0006).

Requirements: HIV-2..HIV-10, SEE-2, INJ-9. Governance objects relayed here are verified against
the trust anchor by the ribosome itself; the relaying peer confers nothing (HIV-10).
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import contextlib
import threading
from collections.abc import Coroutine
from typing import TYPE_CHECKING, Any, TypeVar

from ribosome.crypto import b64u, random_id, unb64u
from ribosome.errors import RibosomeError, VerificationError
from ribosome.hive.artifacts import ArtifactStore
from ribosome.hive.inference import InferenceService, open_result, seal_request
from ribosome.hive.protocol import MessageVerifier, build_message, encode_frame, read_frame
from ribosome.models import ModelProvider
from ribosome.schemas.common import TIER_RANK, Model, SignedObject
from ribosome.schemas.governance import Certificate
from ribosome.schemas.hive import (
    CHUNK_BYTES,
    RELAYABLE_KINDS,
    Advert,
    Chunk,
    Error,
    Have,
    HiveBody,
    InferRequest,
    InferResult,
    Relay,
    Want,
)

if TYPE_CHECKING:
    from ribosome.agent.runtime import Ribosome

T = TypeVar("T")
ADVERT_TTL_S = 600
ADVERT_REFRESH_S = ADVERT_TTL_S // 3  # peers keep an advert ADVERT_TTL_S (RIB-TR-016 TR-M2)
ADVERT_CHECK_S = 2.0  # how often a change in what this host offers is looked for (TR-M4)
CONNECT_TIMEOUT_S = 5.0
STOP_GRACE_S = 2.0  # how long stop() lets inbound handlers and relays in flight finish


async def _close_writer(writer: asyncio.StreamWriter) -> None:
    """Close a connection and wait until its transport is gone, so that none outlives the loop
    (asyncio on Windows with Python 3.11 reports such transports as unclosed; RIB-TR-016)."""
    writer.close()
    with contextlib.suppress(Exception):
        await asyncio.wait_for(writer.wait_closed(), 5)


def _split(addr: str) -> tuple[str, int]:
    host, _, port = addr.rpartition(":")
    return host.strip("[]"), int(port)


class HiveNode:
    def __init__(self, ribosome: Ribosome, host: str = "127.0.0.1", port: int = 0,
                 peers: list[str] | None = None,
                 providers: dict[str, ModelProvider] | None = None,
                 advertise_host: str | None = None) -> None:
        self.ribosome = ribosome
        if advertise_host is None and host in ("0.0.0.0", "::", ""):  # noqa: S104
            raise ValueError("binding to all interfaces needs an explicit advertise_host")
        self.advertise_host = advertise_host or host
        self.peers = list(peers or [])
        self.mv = MessageVerifier(ribosome.anchor, ribosome.state.revoked,
                                  ribosome.state.held_genome, ribosome.clock)
        self.artifacts = ArtifactStore(ribosome.home / "artifacts", ribosome.state.held_genome)
        cert = ribosome.state.cert
        self.service: InferenceService | None = (
            InferenceService(cert, ribosome.kx_key, providers or {},
                             stopped=lambda: ribosome.wiped or ribosome.state.halted
                             or ribosome.state.paused)
            if cert.serves_inference else None)
        self.providers = providers or {}
        self.adverts: dict[str, tuple[Advert, Certificate, str, int]] = {}
        self.addr_of: dict[str, str] = {}
        self.peer_artifacts: dict[str, set[str]] = {}
        self.received: list[str] = []
        self.rejected = 0
        self.sent_frames: list[bytes] = []  # for egress analysis in tests (SEE-2)
        self._bind = (host, port)
        self.port = 0
        self.loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self.loop.run_forever, name="ribosome-hive",
                                        daemon=True)
        self._server: asyncio.base_events.Server | None = None
        self._tasks: set[asyncio.Task[Any]] = set()  # inbound handlers and relays in flight
        self._refresher: concurrent.futures.Future[None] | None = None

    # lifecycle ---------------------------------------------------------------------------

    def start(self) -> None:
        self._thread.start()
        self._run(self._start_server(), 10)
        self.ribosome.relay_hook = self.relay
        self._refresher = asyncio.run_coroutine_threadsafe(self._refresh_adverts(), self.loop)

    async def _refresh_adverts(self) -> None:
        """Advertise again before peers forget the last advert, so that a peer that restarted,
        or one that holds this host's previous certificate, learns of it again. Advertise at
        once when what this host offers changes (a halt, a resume, a pause), so that peers do
        not wait a refresh interval to stop or resume asking it (TR-M4)."""
        offered, sent_at = self._serving(), self.loop.time()
        while True:
            await asyncio.sleep(ADVERT_CHECK_S)
            serving = self._serving()
            if serving == offered and self.loop.time() - sent_at < ADVERT_REFRESH_S:
                continue
            with contextlib.suppress(Exception):  # a peer that is down must not end the loop
                await self._broadcast(self._msg("ADVERT", self._advert()), set())
            offered, sent_at = serving, self.loop.time()

    async def _start_server(self) -> None:
        self._server = await asyncio.start_server(self._handle, self._bind[0], self._bind[1])
        self.port = int(self._server.sockets[0].getsockname()[1])

    def stop(self) -> None:
        if self.ribosome.relay_hook == self.relay:
            self.ribosome.relay_hook = None  # nothing may be relayed through a stopped node
        if not self._thread.is_alive():  # never started, or already stopped
            self.loop.close()
            return

        async def _close() -> None:
            if self._refresher is not None:
                self._refresher.cancel()
            if self._server is not None:
                self._server.close()
            # Python 3.11's wait_closed does not wait for connections being handled, and 3.12's
            # waits for them without limit: let work in flight finish briefly, then cancel it
            # (RIB-TR-014 TR-L2)
            if self._tasks:
                _done, pending = await asyncio.wait(set(self._tasks), timeout=STOP_GRACE_S)
                for t in pending:
                    t.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
            if self._server is not None:
                await self._server.wait_closed()
            await asyncio.sleep(0)  # let the transports' own close callbacks run

        try:
            self._run(_close(), 5)
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self._thread.join(5)
            if not self._thread.is_alive():
                self.loop.close()  # releases its selector and wake-up sockets (TR-L3)

    def _run(self, coro: Coroutine[Any, Any, T], timeout: float) -> T:
        return asyncio.run_coroutine_threadsafe(coro, self.loop).result(timeout)

    async def _tracked(self, coro: Coroutine[Any, Any, T]) -> T:
        """Run ``coro`` as work in flight that ``stop`` waits for or cancels."""
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        try:
            return await coro
        finally:
            if task is not None:
                self._tasks.discard(task)

    @property
    def address(self) -> str:
        return f"{self._bind[0]}:{self.port}"

    # outbound ----------------------------------------------------------------------------

    def _msg(self, type_: str, payload: Model) -> SignedObject:
        c = self.ribosome
        return build_message(type_, payload, c.sign_key, c.state.cert_obj, c.ribosome_id,
                             c.clock())

    async def _exchange(self, addr: str, obj: SignedObject, want_reply: bool,
                        timeout: float) -> list[bytes]:
        host, port = _split(addr)
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port),
                                                CONNECT_TIMEOUT_S)
        try:
            frame = encode_frame(obj, self.mv.max_frame())
            self.sent_frames.append(frame)
            writer.write(frame)
            await writer.drain()
            replies: list[bytes] = []
            if want_reply:
                while True:
                    f = await asyncio.wait_for(read_frame(reader, self.mv.max_frame()), timeout)
                    if f is None:
                        break
                    replies.append(f)
            return replies
        finally:
            await _close_writer(writer)

    async def _broadcast(self, obj: SignedObject, exclude: set[str]) -> int:
        sent = 0
        for addr in self.peers:
            if addr in exclude:
                continue
            try:
                await self._exchange(addr, obj, False, 5)
                sent += 1
            except (TimeoutError, OSError, ValueError):
                continue
        return sent

    def _serving(self) -> bool:
        s = self.service
        return s is not None and not s.stopped()  # a halted host offers nothing (HIV-12)

    def _advert(self) -> Advert:
        s = self.service
        serving = self._serving()
        return Advert(accepts_inference=serving,
                      clearance=self.ribosome.state.cert.clearance if serving else None,
                      models=sorted(self.providers) if serving else [],
                      queue_len=s.queue_len if s else 0, hive_host=self.advertise_host,
                      hive_port=self.port)

    def advertise(self) -> int:
        return self._run(self._broadcast(self._msg("ADVERT", self._advert()), set()), 30)

    def announce_artifacts(self) -> int:
        have = Have(artifacts=self.artifacts.available())
        return self._run(self._broadcast(self._msg("HAVE", have), set()), 30)

    def relay(self, obj: SignedObject, exclude_sender: str | None = None) -> None:
        """Forward a governance object to every peer except the one it came from (HIV-5)."""
        if obj.kind not in RELAYABLE_KINDS:
            return
        exclude = {self.addr_of[exclude_sender]} if exclude_sender in self.addr_of else set()
        msg = self._msg("RELAY", Relay(object=obj))
        coro = self._tracked(self._broadcast(msg, exclude))
        if threading.current_thread() is self._thread:
            self.loop.create_task(coro)
        else:
            asyncio.run_coroutine_threadsafe(coro, self.loop)

    def fetch_artifact(self, sha: str, addr: str, timeout: float = 60) -> bool:
        """Download an allow-listed artifact chunk by chunk, verifying the hash (HIV-2)."""
        if not self.artifacts.allowed(sha):
            raise RibosomeError("artifact is not on the Genome allowlist")
        offset = 0
        while True:
            want = Want(sha256=sha, offset=offset, length=CHUNK_BYTES)
            replies = self._run(self._exchange(addr, self._msg("WANT", want), True, timeout),
                                timeout + 5)
            if not replies:
                return False
            msg, payload, _ = self.mv.verify(replies[0])
            if msg.type != "CHUNK" or not isinstance(payload, Chunk) or payload.sha256 != sha:
                return False
            data = unb64u(payload.data)
            if not data:
                return False
            if self.artifacts.write_chunk(sha, offset, data, payload.total_size):
                return True
            offset += len(data)

    def compute_hosts(self, classification: str, model: str) -> list[tuple[Advert, Certificate,
                                                                            str]]:
        now = self.ribosome.clock()
        revoked = self.ribosome.state.revoked()
        out = []
        for adv, cert, addr, at in list(self.adverts.values()):
            if now - at > ADVERT_TTL_S or not adv.accepts_inference or not cert.serves_inference:
                continue
            if cert.clearance is None or TIER_RANK[classification] > TIER_RANK[cert.clearance]:
                continue  # HIV-6
            if model not in adv.models or cert.serial in revoked or now >= cert.expires_at:
                continue
            out.append((adv, cert, addr))
        return sorted(out, key=lambda t: t[0].queue_len)

    def infer(self, model: str, classification: str, system: str, prompt: str,
              max_tokens: int = 512, json_mode: bool = False, timeout: float = 120) -> str:
        """Brokered inference. Raises OSError when no cleared host can answer."""
        hosts = self.compute_hosts(classification, model)
        if not hosts:
            raise OSError("no compute host cleared for this classification")
        _adv, cert, addr = hosts[0]
        now = self.ribosome.clock()
        pending = seal_request(cert.kx_key.raw(), random_id(16), model, classification,
                               {"system": system, "prompt": prompt, "max_tokens": max_tokens,
                                "json_mode": json_mode}, now + int(timeout))
        try:
            replies = self._run(self._exchange(addr, self._msg("INFER_REQUEST", pending.request),
                                               True, timeout), timeout + 5)
            for frame in replies:
                _msg, payload, rcert = self.mv.verify(frame)
                if rcert.ribosome_id == cert.ribosome_id and isinstance(payload, InferResult):
                    return open_result(pending, payload)
        except (VerificationError, TimeoutError) as exc:
            raise OSError(f"inference failed: {exc}") from exc
        raise OSError("no inference result")

    # inbound -----------------------------------------------------------------------------

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        await self._tracked(self._handle_one(reader, writer))

    async def _handle_one(self, reader: asyncio.StreamReader,
                          writer: asyncio.StreamWriter) -> None:
        if self.ribosome.wiped:
            await _close_writer(writer)
            return
        try:
            frame = await asyncio.wait_for(read_frame(reader, self.mv.max_frame()), 30)
            if frame is None:
                return
            msg, payload, cert = self.mv.verify(frame)
            self.received.append(msg.type)
            peer = writer.get_extra_info("peername")
            for reply in await self._dispatch(msg, payload, cert, str(peer[0]) if peer else ""):
                writer.write(encode_frame(reply, self.mv.max_frame()))
                await writer.drain()
        except (TimeoutError, RibosomeError, ValueError, asyncio.IncompleteReadError,
                ConnectionError, OSError):
            self.rejected += 1
            with contextlib.suppress(Exception):  # audit failure must not stop the node
                self.ribosome.audit.append("hive_frame_rejected")
        finally:
            await _close_writer(writer)

    async def _dispatch(self, msg: HiveBody, payload: Model, cert: Certificate,
                        peer_host: str) -> list[SignedObject]:
        loop = asyncio.get_running_loop()
        if isinstance(payload, Advert):
            if payload.hive_host != peer_host:
                return []  # signed address must match the connection: no redirection by replay
            if payload.accepts_inference and (not cert.serves_inference
                                              or payload.clearance != cert.clearance):
                return []  # an advert may not claim more than the certificate grants
            addr = f"{peer_host}:{payload.hive_port}"
            self.addr_of[cert.ribosome_id] = addr
            self.adverts[cert.ribosome_id] = (payload, cert, addr, self.ribosome.clock())
            return []
        if isinstance(payload, Have):
            self.peer_artifacts[cert.ribosome_id] = {
                a for a in payload.artifacts if self.artifacts.allowed(a)}
            return []
        if isinstance(payload, Want):
            if not self.artifacts.has(payload.sha256):
                return [self._msg("ERROR", Error(code="not_available", detail=""))]
            data, total = self.artifacts.read_chunk(payload.sha256, payload.offset,
                                                    payload.length)
            return [self._msg("CHUNK", Chunk(sha256=payload.sha256, offset=payload.offset,
                                             total_size=total, data=b64u(data)))]
        if isinstance(payload, InferRequest):
            if self.service is None:  # HIV-8
                return [self._msg("INFER_RESULT", InferResult(
                    request_id=payload.request_id, status="refused", nonce="", ciphertext="",
                    reason="this host does not serve inference"))]
            result = await loop.run_in_executor(None, self.service.handle, payload,
                                                self.ribosome.clock())
            return [self._msg("INFER_RESULT", result)]
        if isinstance(payload, Relay):
            obj = payload.object
            if obj.kind not in RELAYABLE_KINDS:
                return []
            new = await loop.run_in_executor(None, self._accept, obj)
            if new:
                self.relay(obj, exclude_sender=cert.ribosome_id)
            return []
        return []

    def _accept(self, obj: SignedObject) -> bool:
        """HIV-10: verified against the anchor by the ribosome, whoever relayed it. Halts do not
        wait for the ribosome lock, so they take effect even during a long cycle."""
        try:
            if obj.kind == "halt_order":
                return self.ribosome.accept_object(obj)
            with self.ribosome.lock:
                return self.ribosome.accept_object(obj)
        except VerificationError:
            self.ribosome.audit.append("relay_rejected", kind=obj.kind)
            return False

"""Process starts on Linux, told by the kernel as they happen.

Listing /proc every few milliseconds costs a fifth of a core and still misses a process that
lives for less than the gap. The kernel's process connector sends a message for every fork, exec
and exit instead: nothing to list, and nothing too short to see.

The messages hold numbers only (which process, which parent). The one event that carries text, a
process renaming itself, is skipped unread, so nothing a process says about itself comes in here.

The connector answers only a process in the machine's first pid and user namespaces, and before
Linux 6.6 only root. Anywhere else `Feed` raises OSError, and the caller lists /proc as before.
"""

from __future__ import annotations

import errno
import os
import socket
import struct
import sys
import time

FORK, EXEC, EXIT = 0x00000001, 0x00000002, 0x80000000  # the kernel's own numbers (PROC_EVENT_*)
LOST = -1  # not from the kernel: the socket's buffer filled and the kernel dropped events

_AF_NETLINK, _NETLINK_CONNECTOR = 16, 11
_CN_IDX_PROC, _CN_VAL_PROC = 1, 1  # the connector's process channel, which is also its multicast group
_PROC_CN_MCAST_LISTEN = 1
_NLMSG_DONE = 3  # "a whole message": the type the connector sends and expects
_ACK = 0  # PROC_EVENT_NONE, the kernel's answer to a subscription
_HEADER = "IHHII"  # nlmsghdr: length, type, flags, sequence, sender's port
_CONNECTOR = "IIIIHH"  # cn_msg: channel index and value, sequence, ack, body length, flags
_EVENT = "IIQ"  # proc_event: what happened, on which cpu, when; then numbers that depend on `what`
_HEADER_SIZE, _CONNECTOR_SIZE, _EVENT_SIZE = 16, 20, 16
ANSWER_WITHIN = 0.5  # seconds; the kernel answers before `send` returns, so this is only ever a refusal
RECEIVE_BUFFER = 1 << 20  # bytes of events the kernel may hold for us between two reads


def subscribe_message(port: int, seq: int = 0, order: str = "=") -> bytes:
    """The request that makes the kernel start sending process events to the group we joined."""
    body = struct.pack(order + "I", _PROC_CN_MCAST_LISTEN)
    connector = struct.pack(order + _CONNECTOR, _CN_IDX_PROC, _CN_VAL_PROC, seq, 0, len(body), 0)
    total = _HEADER_SIZE + len(connector) + len(body)
    return struct.pack(order + _HEADER, total, _NLMSG_DONE, 0, 0, port) + connector + body


def _payloads(raw: bytes, order: str):
    """Each process-connector message in a buffer, as (sequence, what happened, the bytes after)."""
    at = 0
    while at + _HEADER_SIZE <= len(raw):
        length, kind = struct.unpack_from(order + "IH", raw, at)
        if length < _HEADER_SIZE or at + length > len(raw):
            return  # cut short, or not netlink at all: nothing after it can be trusted
        body, end = at + _HEADER_SIZE, at + length
        at += (length + 3) & ~3  # messages are padded to four bytes
        if kind != _NLMSG_DONE or end - body < _CONNECTOR_SIZE + _EVENT_SIZE:
            continue
        index, value, seq = struct.unpack_from(order + "III", raw, body)
        if (index, value) != (_CN_IDX_PROC, _CN_VAL_PROC):
            continue
        what = struct.unpack_from(order + "I", raw, body + _CONNECTOR_SIZE)[0]
        yield seq, what, raw[body + _CONNECTOR_SIZE + _EVENT_SIZE:end]


def parse_events(raw: bytes, order: str = "=") -> list[tuple[int, int, int | None]]:
    """What the kernel sent, as (FORK, EXEC or EXIT; the process; its parent, when the event says).

    Linux gives every thread a pid and reports threads too. A process is the thread whose pid is
    its thread group's, so only those are kept, and a parent is always the parent's thread group:
    the process, whichever of its threads did the forking.
    """
    out: list[tuple[int, int, int | None]] = []
    for _seq, what, rest in _payloads(raw, order):
        if what == FORK and len(rest) >= 16:
            _parent_thread, parent, child_thread, child = struct.unpack_from(order + "4i", rest)
            if child_thread == child:
                out.append((FORK, child, parent))
        elif what == EXEC and len(rest) >= 8:
            thread, pid = struct.unpack_from(order + "2i", rest)
            if thread == pid:
                out.append((EXEC, pid, None))
        elif what == EXIT and len(rest) >= 8:
            thread, pid = struct.unpack_from(order + "2i", rest)
            # since Linux 4.18 the parent follows the exit code and signal
            parent = struct.unpack_from(order + "i", rest, 20)[0] if len(rest) >= 24 else None
            if thread == pid:
                out.append((EXIT, pid, parent))
    return out


def parse_acks(raw: bytes, order: str = "=") -> dict[int, int]:
    """The kernel's answers to subscriptions in a buffer: the number each request was sent under,
    and its error (0 for none). Every subscriber's answer goes to the whole group."""
    return {seq: struct.unpack_from(order + "I", rest)[0]
            for seq, what, rest in _payloads(raw, order) if what == _ACK and len(rest) >= 4}


def _socket() -> socket.socket:
    if not sys.platform.startswith("linux"):
        raise OSError(errno.EPROTONOSUPPORT, "the process connector is Linux's")
    return socket.socket(_AF_NETLINK, socket.SOCK_DGRAM, _NETLINK_CONNECTOR)


class Feed:
    """An open subscription to the kernel's process events.

    Opening raises OSError when the kernel will not send them: no such socket (not Linux, or a
    kernel built without the connector), not allowed, or no answer, which is what a container gets.
    """

    def __init__(self, socket_factory=_socket, seq: int | None = None, clock=time.monotonic):
        self.lost = 0  # how many times the kernel dropped events because we read too slowly
        self._sock = socket_factory()
        try:
            try:
                self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, RECEIVE_BUFFER)
            except OSError:
                pass  # a smaller buffer still works
            self._sock.bind((0, _CN_IDX_PROC))  # port 0: the kernel picks one
            seq = os.getpid() if seq is None else seq
            self._sock.send(subscribe_message(self._sock.getsockname()[0], seq))
            self._await_answer(seq, clock)
        except BaseException:
            self.close()
            raise

    def _await_answer(self, seq: int, clock) -> None:
        """Read until the kernel answers a request to listen. Events that arrive first are from
        before the watch began, and are dropped."""
        deadline = clock() + ANSWER_WITHIN
        while True:
            left = deadline - clock()
            if left <= 0:
                raise OSError(errno.ETIMEDOUT, "the kernel did not answer: process events are not sent to a container")
            self._sock.settimeout(left)
            try:
                answers = parse_acks(self._sock.recv(65536))
            except socket.timeout:
                continue
            except OSError as problem:
                if problem.errno != errno.ENOBUFS:
                    raise
                continue  # a flood from before the watch began; the answer may be among what was dropped
            # the kernel numbers its answers itself, so ours cannot be picked out by the number we
            # sent. Any yes will do: an answer goes to the whole group, and so do the events
            if 0 in answers.values():
                return
            for error in answers.values():
                raise OSError(error, os.strerror(error))

    def events(self, deadline: float, clock=time.monotonic):
        """Yield (event, pid, parent pid) until `clock()` reaches `deadline`. When the kernel has
        dropped events, (LOST, 0, None) is yielded in their place. Any other failure of the socket
        ends the feed early: the caller can tell by the clock."""
        while True:
            left = deadline - clock()
            if left <= 0:
                return
            self._sock.settimeout(left)
            try:
                raw = self._sock.recv(65536)
            except socket.timeout:
                continue
            except OSError as problem:
                if problem.errno != errno.ENOBUFS:
                    return
                self.lost += 1
                yield LOST, 0, None
                continue
            yield from parse_events(raw)

    def close(self) -> None:
        self._sock.close()

"""The kernel's process events, parsed from the bytes it sends. No socket is opened here."""
from __future__ import annotations

import contextlib
import errno
import socket
import sys

import pytest

from culprit import _netlink
from culprit._netlink import EXEC, EXIT, FORK, LOST

LITTLE = "<"  # the bytes below are written out as a little-endian machine sends them


def message(what: str, body: str, seq: int = 0, ack: int = 0) -> bytes:
    """One event as the kernel sends it: a netlink header, a connector header, then the event."""
    event = bytes.fromhex(what + "00000000" + "0000000000000000" + body)  # what, cpu, time, the rest
    connector = (bytes.fromhex("01000000" "01000000") + seq.to_bytes(4, "little") + ack.to_bytes(4, "little")
                 + len(event).to_bytes(2, "little") + bytes(2))
    total = 16 + len(connector) + len(event)
    return total.to_bytes(4, "little") + bytes.fromhex("0300" "0000" "00000000" "00000000") + connector + event


def fork(parent: int, child: int, parent_thread: int | None = None, child_thread: int | None = None) -> bytes:
    numbers = (parent_thread or parent, parent, child_thread or child, child)
    return message("01000000", b"".join(n.to_bytes(4, "little") for n in numbers).hex())


def exec_(pid: int) -> bytes:
    return message("02000000", (pid.to_bytes(4, "little") * 2).hex())


def exit_(pid: int, parent: int) -> bytes:
    numbers = (pid, pid, 0, 17, parent, parent)  # pid twice, exit code, signal, parent twice
    return message("00000080", b"".join(n.to_bytes(4, "little") for n in numbers).hex())


def ack(seq: int, error: int = 0) -> bytes:
    return message("00000000", error.to_bytes(4, "little").hex(), seq=seq, ack=1)


def test_the_subscribe_message_asks_the_process_connector_to_start_sending():
    # Act
    sent = _netlink.subscribe_message(port=0x1234, seq=7, order=LITTLE)
    # Assert: 40 bytes in all, a finished message from port 0x1234; connector 1.1, our number 7,
    # four bytes of body; the body is 1, "listen"
    assert sent == bytes.fromhex("28000000" "0300" "0000" "00000000" "34120000"
                                 "01000000" "01000000" "07000000" "00000000" "0400" "0000"
                                 "01000000")


def test_a_fork_is_the_new_process_and_the_process_that_forked_it():
    # Arrange: thread 41 of process 40 forks process 50
    raw = bytes.fromhex("44000000" "0300" "0000" "00000000" "00000000"  # 68 bytes, finished, from the kernel
                        "01000000" "01000000" "00000000" "00000000" "2000" "0000"  # connector 1.1, 32 bytes follow
                        "01000000" "03000000" "1122334455667788"  # a fork, on cpu 3, at some time
                        "29000000" "28000000" "32000000" "32000000")  # parent thread 41 of 40, child 50 of 50
    # Act
    events = _netlink.parse_events(raw, order=LITTLE)
    # Assert
    assert events == [(FORK, 50, 40)]


def test_an_exec_has_no_parent_and_an_exit_carries_one():
    # Arrange
    raw = exec_(50) + exit_(50, parent=40)
    # Act
    events = _netlink.parse_events(raw, order=LITTLE)
    # Assert
    assert events == [(EXEC, 50, None), (EXIT, 50, 40)]


def test_an_exit_from_an_older_kernel_has_no_parent():
    # Arrange: before Linux 4.18 an exit ended after the signal
    raw = message("00000080", "32000000" "32000000" "00000000" "11000000")
    # Act
    events = _netlink.parse_events(raw, order=LITTLE)
    # Assert
    assert events == [(EXIT, 50, None)]


def test_a_new_thread_and_a_thread_ending_are_not_processes():
    # Arrange: process 40 starts thread 44, which later ends
    raw = fork(40, 40, child_thread=44) + message("00000080", "2c000000" "28000000" "00000000" "11000000" "01000000" "01000000")
    # Act
    events = _netlink.parse_events(raw, order=LITTLE)
    # Assert
    assert events == []


def test_several_events_in_one_buffer_come_out_in_order():
    # Arrange
    raw = fork(40, 50) + exec_(50) + fork(50, 51) + exit_(51, parent=50)
    # Act
    events = _netlink.parse_events(raw, order=LITTLE)
    # Assert
    assert events == [(FORK, 50, 40), (EXEC, 50, None), (FORK, 51, 50), (EXIT, 51, 50)]


def test_a_renamed_process_gives_no_event_and_its_new_name_is_never_read():
    # Arrange: process 50 sets its short name to a secret; the kernel sends the name with the event
    secret = b"hunter2hunter2\0\0"
    raw = message("00020000", "32000000" "32000000" + secret.hex()) + exec_(50)
    # Act
    events = _netlink.parse_events(raw, order=LITTLE)
    # Assert: only the exec, and nothing that came out holds the name
    assert events == [(EXEC, 50, None)]
    assert "hunter2" not in repr(events)


@pytest.mark.parametrize("raw", [
    b"", b"\x01\x02\x03",  # nothing, and less than a header
    fork(40, 50)[:-9],  # a message cut short
    bytes.fromhex("08000000" "0300" "0000" "00000000" "00000000"),  # a length smaller than its own header
    bytes.fromhex("24000000" "0200" "0000" "00000000" "00000000" "ffffffff") + bytes(16),  # a netlink error
    message("01000000", "28000000")[:16] + bytes.fromhex("07000000") + message("01000000", "28000000")[20:],  # another connector
])
def test_bytes_that_are_not_a_whole_process_event_give_nothing(raw):
    assert _netlink.parse_events(raw, order=LITTLE) == []


def test_an_answer_to_our_own_subscription_is_told_from_anyone_elses():
    # Arrange: the kernel answers every subscriber on the same channel, each under the number they sent
    raw = ack(seq=9) + fork(40, 50) + ack(seq=7) + ack(seq=8, error=errno.EPERM)
    # Act
    answers = _netlink.parse_acks(raw, order=LITTLE)
    # Assert: the number each was sent under, and the error (0 is none)
    assert answers == {9: 0, 7: 0, 8: errno.EPERM}


class FakeSocket:
    """A socket that hands out the buffers it was given, one a call; an exception is raised instead."""

    def __init__(self, *received):
        self.received = list(received)
        self.sent: list[bytes] = []
        self.closed = False
        self.bound = None

    def bind(self, address):
        self.bound = address

    def getsockname(self):
        return (4321, 1)

    def setsockopt(self, *args):
        pass

    def settimeout(self, seconds):
        pass

    def send(self, data):
        self.sent.append(data)

    def recv(self, size):
        if not self.received:
            raise socket.timeout()
        item = self.received.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item

    def close(self):
        self.closed = True


def ticking(step: float = 1.0):
    now = {"t": 0.0}

    def clock():
        now["t"] += step
        return now["t"]
    return clock


little_endian = pytest.mark.skipif(sys.byteorder != "little", reason="the bytes here are as a little-endian kernel sends them")


@little_endian
def test_opening_subscribes_and_waits_for_the_kernel_to_say_yes():
    # Arrange: events from before we asked, then the answer to our number
    sock = FakeSocket(fork(1, 2), ack(seq=77))
    # Act
    feed = _netlink.Feed(socket_factory=lambda: sock, seq=77, clock=ticking(0.01))
    # Assert: bound to the process group, the request went out under our port and number
    assert sock.bound == (0, 1)
    assert sock.sent == [_netlink.subscribe_message(port=4321, seq=77)]
    assert not sock.closed and feed.lost == 0


@little_endian
def test_an_answer_under_the_kernels_own_number_is_still_a_yes():
    # Arrange: what Linux 7.0 sent an ordinary user who asked under number 4242. The kernel
    # numbers its answers itself (here 469) and does not send ours back
    answer = bytes.fromhex("4c00000003000000d5010000000000000100000001000000d5010000010000002800000000000000"
                           "000000004a39e4134b240200000000000000000000000000000000000000000000000000")
    sock = FakeSocket(answer)
    # Act
    feed = _netlink.Feed(socket_factory=lambda: sock, seq=4242, clock=ticking(0.01))
    # Assert
    assert not sock.closed and feed.lost == 0


@little_endian
def test_a_kernel_that_refuses_the_subscription_is_an_error_and_the_socket_is_closed():
    # Arrange
    sock = FakeSocket(ack(seq=77, error=errno.EPERM))
    # Act
    with pytest.raises(PermissionError):
        _netlink.Feed(socket_factory=lambda: sock, seq=77, clock=ticking(0.01))
    # Assert
    assert sock.closed


def test_a_kernel_that_never_answers_is_an_error_and_the_socket_is_closed():
    # Arrange: in a container the kernel takes the request and says nothing
    sock = FakeSocket()
    # Act
    with pytest.raises(OSError):
        _netlink.Feed(socket_factory=lambda: sock, seq=77, clock=ticking(0.2))
    # Assert
    assert sock.closed


def test_a_socket_that_cannot_be_bound_is_closed_and_the_error_is_passed_on():
    # Arrange: before Linux 6.6 only root may join the group
    sock = FakeSocket()
    sock.bind = lambda address: (_ for _ in ()).throw(PermissionError(errno.EPERM, "Operation not permitted"))
    # Act
    with pytest.raises(PermissionError):
        _netlink.Feed(socket_factory=lambda: sock, seq=77)
    # Assert
    assert sock.closed


@pytest.mark.skipif(sys.platform.startswith("linux"), reason="Linux has the connector")
def test_there_is_no_feed_on_a_system_that_is_not_linux():
    with pytest.raises(OSError):
        _netlink.Feed()


@little_endian
def test_events_are_handed_out_until_the_deadline_and_the_socket_is_closed_after():
    # Arrange: two buffers, then silence; the clock moves a second a look
    sock = FakeSocket(ack(seq=77), fork(40, 50) + exec_(50), exit_(50, parent=40))
    clock = ticking()
    # Act
    with contextlib.closing(_netlink.Feed(socket_factory=lambda: sock, seq=77, clock=ticking(0.01))) as feed:
        events = list(feed.events(deadline=6.0, clock=clock))
    # Assert
    assert events == [(FORK, 50, 40), (EXEC, 50, None), (EXIT, 50, 40)]
    assert sock.closed and clock() > 6.0


@little_endian
def test_events_the_kernel_dropped_are_counted_and_the_feed_carries_on():
    # Arrange: the socket's buffer filled up between two reads
    full = OSError(errno.ENOBUFS, "No buffer space available")
    sock = FakeSocket(ack(seq=77), fork(40, 50), full, fork(40, 52), full)
    # Act
    with contextlib.closing(_netlink.Feed(socket_factory=lambda: sock, seq=77, clock=ticking(0.01))) as feed:
        events = list(feed.events(deadline=9.0, clock=ticking()))
    # Assert: told each time, and nothing after it is lost as well
    assert events == [(FORK, 50, 40), (LOST, 0, None), (FORK, 52, 40), (LOST, 0, None)]
    assert feed.lost == 2


@little_endian
def test_any_other_socket_error_ends_the_feed_quietly():
    # Arrange
    sock = FakeSocket(ack(seq=77), fork(40, 50), OSError(errno.EBADF, "Bad file descriptor"), fork(40, 52))
    # Act
    with contextlib.closing(_netlink.Feed(socket_factory=lambda: sock, seq=77, clock=ticking(0.01))) as feed:
        events = list(feed.events(deadline=9.0, clock=ticking()))
    # Assert
    assert events == [(FORK, 50, 40)]

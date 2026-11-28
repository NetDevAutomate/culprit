import errno

import pytest

from culprit import trace as tracing
from culprit._netlink import EXEC, EXIT, FORK, LOST
from culprit.trace import Proc


def proc(pid, ppid, path, *argv):
    return Proc(pid=pid, ppid=ppid, path=path, argv=list(argv) or None)


def test_new_processes_are_charged_to_the_ancestor_that_was_already_running():
    # Arrange: a poller that starts a shell, which starts ps twice; an app that starts one helper
    base = {1: proc(1, 0, "/sbin/launchd", "launchd"),
            10: proc(10, 1, "/usr/bin/python3", "python3", "/h/me/poller.py"),
            20: proc(20, 1, "/Applications/Thing.app/Contents/MacOS/Thing", "Thing")}
    known = {**base,
             100: proc(100, 10, "/bin/sh", "sh", "-c", "ps -p 1"),
             101: proc(101, 100, "/bin/ps", "ps", "-p", "1"),
             102: proc(102, 100, "/bin/ps", "ps", "-p", "1"),
             200: proc(200, 20, "/usr/bin/helper", "helper")}
    # Act
    traced = tracing.attribute(base, known, seconds=2.0, home="/h/me", own_pid=999)
    # Assert
    assert traced.started == 4 and traced.per_second == 2.0
    assert [(s.who, s.pid, s.count) for s in traced.spawners] == [("python3 poller.py", 10, 3), ("Thing.app", 20, 1)]
    assert traced.spawners[0].programs == {"ps": 2, "sh": 1}
    assert traced.by_program == {"ps": 2, "sh": 1, "helper": 1}


def test_a_helper_is_named_with_the_app_that_started_it():
    # Arrange: an app's inline-script helper, running since before the trace, starts ps
    base = {30: proc(30, 1, "/Applications/Models.app/Contents/MacOS/Models", "Models"),
            31: proc(31, 30, "/h/me/.models/node", "node", "-e", "watch()")}
    known = {**base, 400: proc(400, 31, "/bin/ps", "ps")}
    # Act
    traced = tracing.attribute(base, known, seconds=1.0, home="/h/me", own_pid=999)
    # Assert
    assert [s.who for s in traced.spawners] == ["node -e (inline code) (started by Models.app)"]


def test_what_launchd_starts_is_named_by_the_job_not_by_launchd():
    # Arrange: a scheduled job that ran twice, each run starting a child; and a one-off
    base = {1: proc(1, 0, "/sbin/launchd", "launchd")}
    known = {**base,
             100: proc(100, 1, "/bin/bash", "bash", "/h/me/jobs/sync.sh"), 101: proc(101, 100, "/usr/bin/rsync", "rsync"),
             200: proc(200, 1, "/bin/bash", "bash", "/h/me/jobs/sync.sh"), 201: proc(201, 200, "/usr/bin/rsync", "rsync"),
             300: proc(300, 1, "/usr/libexec/helperd", "helperd")}
    # Act
    traced = tracing.attribute(base, known, seconds=1.0, home="/h/me", own_pid=999)
    # Assert
    assert [(s.who, s.pid, s.count) for s in traced.spawners] == [
        ("bash sync.sh (a job launchd starts)", None, 4), ("helperd (a job launchd starts)", None, 1)]


def test_a_process_whose_parent_was_never_seen_is_an_orphan_not_a_guess():
    # Arrange: pid 300's parent 250 came and went between two looks
    base = {2: proc(2, 0, "/usr/bin/other", "other")}
    known = {**base, 300: proc(300, 250, None)}
    # Act
    traced = tracing.attribute(base, known, seconds=1.0, own_pid=999)
    # Assert
    assert [(s.who, s.pid) for s in traced.spawners] == [(tracing.ORPHAN, None)]
    assert traced.by_program == {tracing.UNREAD: 1}


def test_what_culprit_starts_itself_is_left_out():
    # Arrange: culprit is pid 50 and has a child
    base = {50: proc(50, 1, "/usr/bin/python3", "python3", "-m", "culprit")}
    known = {**base, 500: proc(500, 50, "/bin/echo", "echo")}
    # Act
    traced = tracing.attribute(base, known, seconds=1.0, own_pid=50)
    # Assert
    assert traced.started == 0 and traced.spawners == []


def no_feed():
    raise OSError(errno.EPROTONOSUPPORT, "Protocol not supported")


class FakeFeed:
    """Stands in for the kernel's event feed: hands out the events it was given, then waits out
    the watch as a quiet socket would, unless it is told to stop early."""

    def __init__(self, *events, stops_early=False, on_event=None):
        self.given, self.stops_early, self.on_event = list(events), stops_early, on_event
        self.lost = 0
        self.closed = False

    def events(self, deadline, clock):
        for event in self.given:
            if self.on_event:
                self.on_event(event)
            self.lost += event[0] == LOST
            yield event
        while not self.stops_early and clock() < deadline:
            pass

    def close(self):
        self.closed = True


def ticking(step=0.5):
    now = {"t": 0.0}

    def clock():
        now["t"] += step
        return now["t"]
    return clock


def table(procs_by_pid):
    """A process table that can change under the watcher: what lists it, and what reads one process."""
    return (lambda: set(procs_by_pid)), (lambda pid: procs_by_pid.get(pid) or Proc(pid=pid, ppid=None, path=None, argv=None))


def test_observe_reads_a_new_process_again_after_it_execs():
    # Arrange: no event feed; pid 7 appears as a copy of its parent, then becomes git; time moves 1 s a look
    tables = [{1}, {1, 7}, {1, 7}, {1}]
    looks = {"n": 0}
    reads = {7: [proc(7, 1, "/bin/zsh", "zsh"), proc(7, 1, "/usr/bin/git", "git", "status")]}

    def list_pids():
        looks["n"] += 1
        return tables[min(looks["n"] - 1, len(tables) - 1)]

    def read(pid):
        return proc(1, 0, "/sbin/launchd") if pid == 1 else (reads[7].pop(0) if len(reads[7]) > 1 else reads[7][0])

    now = {"t": 0.0}

    def clock():
        now["t"] += 0.5
        return now["t"]

    # Act
    base, known, elapsed = tracing.observe(3.0, list_pids=list_pids, read_proc=read, clock=clock, sleep=lambda s: None,
                                           open_feed=no_feed)
    # Assert
    assert set(base) == {1} and known[7].path == "/usr/bin/git" and known[7].argv == ["git", "status"]
    assert elapsed >= 3.0


@pytest.mark.parametrize("problem", [
    PermissionError(errno.EPERM, "Operation not permitted"),  # before Linux 6.6, for anyone but root
    OSError(errno.EPROTONOSUPPORT, "Protocol not supported"),  # not Linux, or a kernel built without it
    OSError(errno.ETIMEDOUT, "the kernel did not answer"),  # a container
])
def test_without_an_event_feed_the_table_is_listed_as_before_and_nothing_is_said(problem, capsys):
    # Arrange: pid 7 is there on the second look
    tables = [{1}, {1, 7}]
    list_pids = lambda: tables.pop(0) if len(tables) > 1 else tables[0]
    read = lambda pid: proc(pid, 1 if pid == 7 else 0, "/usr/bin/git" if pid == 7 else "/sbin/init")

    def refuse():
        raise problem

    # Act
    watched = tracing.watch(2.0, list_pids=list_pids, read_proc=read, clock=ticking(), sleep=lambda s: None, open_feed=refuse)
    # Assert
    assert set(watched.base) == {1} and watched.known[7].path == "/usr/bin/git"
    assert watched.feed == tracing.POLLING and watched.lost == 0
    assert capsys.readouterr() == ("", "")


def test_with_an_event_feed_a_process_is_read_when_it_execs_and_the_table_is_listed_once():
    # Arrange: zsh (10) forks 7, which is still a copy of zsh when read, then execs git
    now = {1: proc(1, 0, "/sbin/init"), 10: proc(10, 1, "/bin/zsh", "zsh")}
    list_pids, read = table(now)
    listed = {"n": 0}

    def counted():
        listed["n"] += 1
        return list_pids()

    def happens(event):
        if event == (FORK, 7, 10):
            now[7] = proc(7, 10, "/bin/zsh", "zsh")
        if event == (EXEC, 7, None):
            now[7] = proc(7, 10, "/usr/bin/git", "git", "status")

    feed = FakeFeed((FORK, 7, 10), (EXEC, 7, None), (EXIT, 7, 10), on_event=happens)
    # Act
    watched = tracing.watch(3.0, list_pids=counted, read_proc=read, clock=ticking(), open_feed=lambda: feed)
    # Assert
    assert set(watched.base) == {1, 10} and listed["n"] == 1
    assert watched.known[7] == proc(7, 10, "/usr/bin/git", "git", "status")
    assert watched.feed == tracing.EVENTS and watched.lost == 0 and watched.seconds >= 3.0
    assert feed.closed


def test_observe_gives_the_same_three_things_whichever_way_it_watched():
    # Arrange
    now = {1: proc(1, 0, "/sbin/init")}
    list_pids, read = table(now)
    feed = FakeFeed((FORK, 7, 1))
    # Act
    base, known, elapsed = tracing.observe(3.0, list_pids=list_pids, read_proc=read, clock=ticking(), open_feed=lambda: feed)
    # Assert
    assert set(base) == {1} and set(known) == {1, 7} and elapsed >= 3.0


def test_a_process_gone_before_it_could_be_read_is_counted_under_its_parent_with_no_name():
    # Arrange: a poller starts `true`, which has come and gone by the time its events are read
    now = {1: proc(1, 0, "/sbin/init"), 10: proc(10, 1, "/usr/bin/python3", "python3", "/h/me/poller.py")}
    list_pids, read = table(now)
    feed = FakeFeed((FORK, 7, 10), (EXEC, 7, None), (EXIT, 7, 10))
    # Act
    watched = tracing.watch(1.0, list_pids=list_pids, read_proc=read, clock=ticking(), open_feed=lambda: feed)
    traced = tracing.attribute(watched.base, watched.known, 1.0, home="/h/me", own_pid=999)
    # Assert
    assert watched.known[7] == proc(7, 10, None)
    assert [(s.who, s.pid, s.count, s.programs) for s in traced.spawners] == [("python3 poller.py", 10, 1, {tracing.UNREAD: 1})]


def test_a_process_gone_by_its_exec_is_not_named_after_the_program_it_was_forked_from():
    # Arrange: 7 was read as a copy of the shell that forked it, and had gone when its exec was read
    now = {1: proc(1, 0, "/sbin/init"), 10: proc(10, 1, "/bin/sh", "sh", "/h/me/loop.sh")}
    list_pids, read = table(now)

    def happens(event):
        if event == (FORK, 7, 10):
            now[7] = proc(7, 10, "/bin/sh", "sh", "/h/me/loop.sh")
        if event == (EXEC, 7, None):
            del now[7]

    feed = FakeFeed((FORK, 7, 10), (EXEC, 7, None), on_event=happens)
    # Act
    watched = tracing.watch(1.0, list_pids=list_pids, read_proc=read, clock=ticking(), open_feed=lambda: feed)
    # Assert: it ran something, and that was not the shell
    assert watched.known[7] == proc(7, 10, None)


def test_a_process_read_after_its_exec_keeps_its_name_when_the_exec_is_heard_too_late():
    # Arrange: events are read a moment after they happen. 7 was already git when its fork was
    # read, and had gone when its exec was
    now = {1: proc(1, 0, "/sbin/init"), 10: proc(10, 1, "/bin/sh", "sh", "/h/me/loop.sh")}
    list_pids, read = table(now)

    def happens(event):
        if event == (FORK, 7, 10):
            now[7] = proc(7, 10, "/usr/bin/git", "git", "--version")
        if event == (EXEC, 7, None):
            del now[7]

    feed = FakeFeed((FORK, 7, 10), (EXEC, 7, None), on_event=happens)
    # Act
    watched = tracing.watch(1.0, list_pids=list_pids, read_proc=read, clock=ticking(), open_feed=lambda: feed)
    # Assert
    assert watched.known[7] == proc(7, 10, "/usr/bin/git", "git", "--version")


def test_the_parent_a_fork_names_is_kept_when_the_process_can_no_longer_say():
    # Arrange: 7's parent 10 exits first, so 7 itself now reads as a child of pid 1
    now = {1: proc(1, 0, "/sbin/init"), 10: proc(10, 1, "/bin/sh", "sh", "/h/me/loop.sh")}
    list_pids, read = table(now)

    def happens(event):
        if event == (FORK, 7, 10):
            now[7] = proc(7, 1, "/usr/bin/sleep", "sleep", "9")

    feed = FakeFeed((FORK, 7, 10), on_event=happens)
    # Act
    watched = tracing.watch(1.0, list_pids=list_pids, read_proc=read, clock=ticking(), open_feed=lambda: feed)
    # Assert
    assert watched.known[7].ppid == 10


def test_a_process_whose_fork_was_not_heard_takes_its_parent_from_its_exit():
    # Arrange: only 7's exec and exit arrive, and it has gone by then
    now = {1: proc(1, 0, "/sbin/init"), 10: proc(10, 1, "/bin/sh", "sh", "/h/me/loop.sh")}
    list_pids, read = table(now)
    feed = FakeFeed((EXEC, 7, None), (EXIT, 7, 10), (EXIT, 8, 10))
    # Act
    watched = tracing.watch(1.0, list_pids=list_pids, read_proc=read, clock=ticking(), open_feed=lambda: feed)
    # Assert: 7 is counted under 10; 8, which only ended, began before the watch and is not
    assert watched.known[7] == proc(7, 10, None) and 8 not in watched.known


def test_events_about_processes_that_were_already_running_start_nothing():
    # Arrange: a fork heard after the table was listed, for a process already in it; a shell that execs
    now = {1: proc(1, 0, "/sbin/init"), 10: proc(10, 1, "/bin/sh", "sh", "/h/me/loop.sh")}
    list_pids, read = table(now)
    feed = FakeFeed((FORK, 10, 1), (EXEC, 10, None), (EXIT, 10, 1))
    # Act
    watched = tracing.watch(1.0, list_pids=list_pids, read_proc=read, clock=ticking(), open_feed=lambda: feed)
    # Assert
    assert watched.known == watched.base and watched.base[10].path == "/bin/sh"


def test_a_child_forked_by_a_shell_that_has_since_become_another_program_is_not_named_after_either():
    # Arrange: sh (10) was running, execs into make, which forks 7; 7 is read as a copy of make and
    # has gone by its exec. Against the sh on record it would look like a program of its own
    now = {1: proc(1, 0, "/sbin/init"), 10: proc(10, 1, "/bin/sh", "sh", "/h/me/build.sh")}
    list_pids, read = table(now)

    def happens(event):
        if event == (EXEC, 10, None):
            now[10] = proc(10, 1, "/usr/bin/make", "make")
        if event == (FORK, 7, 10):
            now[7] = proc(7, 10, "/usr/bin/make", "make")
        if event == (EXEC, 7, None):
            del now[7]

    feed = FakeFeed((EXEC, 10, None), (FORK, 7, 10), (EXEC, 7, None), on_event=happens)
    # Act
    watched = tracing.watch(1.0, list_pids=list_pids, read_proc=read, clock=ticking(), open_feed=lambda: feed)
    # Assert: unknown, and the shell is still on record as what was running when the watch began
    assert watched.known[7] == proc(7, 10, None) and watched.base[10].path == "/bin/sh"


def test_when_the_kernel_drops_events_the_table_is_listed_for_what_was_missed_and_the_loss_is_counted():
    # Arrange: 8 started while events were being dropped and is still running
    now = {1: proc(1, 0, "/sbin/init")}
    list_pids, read = table(now)

    def happens(event):
        if event[0] == LOST:
            now[8] = proc(8, 1, "/usr/bin/rsync", "rsync")

    feed = FakeFeed((FORK, 7, 1), (LOST, 0, None), (FORK, 9, 1), on_event=happens)
    # Act
    watched = tracing.watch(1.0, list_pids=list_pids, read_proc=read, clock=ticking(), open_feed=lambda: feed)
    # Assert
    assert set(watched.known) == {1, 7, 8, 9} and watched.known[8].path == "/usr/bin/rsync"
    assert watched.lost == 1 and watched.feed == tracing.EVENTS


def test_a_feed_that_stops_early_hands_over_to_listing_the_table_for_the_rest_of_the_watch():
    # Arrange: the socket fails after one event; 8 starts afterwards
    now = {1: proc(1, 0, "/sbin/init")}
    list_pids, read = table(now)
    feed = FakeFeed((FORK, 7, 1), stops_early=True)
    # Act
    watched = tracing.watch(3.0, list_pids=list_pids, read_proc=read, clock=ticking(),
                            sleep=lambda s: now.setdefault(8, proc(8, 1, "/usr/bin/rsync", "rsync")), open_feed=lambda: feed)
    # Assert
    assert set(watched.known) == {1, 7, 8} and watched.seconds >= 3.0 and feed.closed


def test_a_secret_on_the_command_line_of_a_process_read_at_its_exec_does_not_come_out():
    # Arrange
    now = {1: proc(1, 0, "/sbin/init"), 10: proc(10, 1, "/usr/bin/python3", "python3", "/h/me/poller.py")}
    list_pids, read = table(now)

    def happens(event):
        if event == (EXEC, 7, None):
            now[7] = proc(7, 10, "/usr/bin/curl", "curl", "--token", "hunter2-hunter2", "https://me:hunter2@example.com/")

    feed = FakeFeed((FORK, 7, 10), (EXEC, 7, None), on_event=happens)
    # Act
    watched = tracing.watch(1.0, list_pids=list_pids, read_proc=read, clock=ticking(), open_feed=lambda: feed)
    traced = tracing.attribute(watched.base, watched.known, 1.0, home="/h/me", own_pid=999)
    # Assert
    assert traced.by_program == {"curl": 1} and "hunter2" not in repr(traced)


def test_what_a_users_own_service_manager_starts_is_named_by_the_job_too():
    # Arrange: Linux gives each logged-in user a service manager of their own, beside pid 1
    base = {1: proc(1, 0, "/sbin/init", "/sbin/init"),
            900: proc(900, 1, "/usr/lib/systemd/systemd", "/usr/lib/systemd/systemd", "--user")}
    known = {**base,
             100: proc(100, 900, "/usr/bin/bash", "bash", "/h/me/jobs/sync.sh"), 101: proc(101, 100, "/usr/bin/rsync", "rsync"),
             300: proc(300, 1, "/usr/sbin/logrotate", "logrotate")}
    # Act
    traced = tracing.attribute(base, known, seconds=1.0, home="/h/me", own_pid=999)
    # Assert
    assert [(s.who, s.pid, s.count) for s in traced.spawners] == [
        ("bash sync.sh (a job systemd starts)", None, 2), ("logrotate (a job init starts)", None, 1)]


def test_a_first_process_that_is_no_service_manager_is_named_like_any_other():
    # Arrange: in a container the first process is the program itself
    base = {1: proc(1, 0, "/usr/bin/python3", "python3", "/app/serve.py")}
    known = {**base, 50: proc(50, 1, "/usr/bin/git", "git", "status")}
    # Act
    traced = tracing.attribute(base, known, seconds=1.0, home="/h/me", own_pid=999)
    # Assert
    assert [(s.who, s.pid, s.count) for s in traced.spawners] == [("python3 serve.py", 1, 1)]


def test_the_kernels_own_threads_are_not_counted_but_what_the_kernel_runs_is():
    # Arrange: Linux lists kernel threads beside processes, as children of pid 2 with no command line
    base = {2: proc(2, 0, None), 10: proc(10, 1, "/usr/bin/python3", "python3", "/h/me/poller.py")}
    known = {**base, 700: proc(700, 2, None), 701: proc(701, 2, "/usr/sbin/modprobe", "modprobe", "-q", "fuse"),
             702: proc(702, 10, "/bin/ps", "ps")}
    # Act
    traced = tracing.attribute(base, known, seconds=1.0, home="/h/me", own_pid=999, kernel_parent=2)
    # Assert: the new kernel thread is left out; the program the kernel started is charged to the kernel
    assert traced.started == 2 and traced.by_program == {"modprobe": 1, "ps": 1}
    assert sorted((s.who, s.pid) for s in traced.spawners) == [(tracing.KERNEL, 2), ("python3 poller.py", 10)]


def test_a_first_process_that_cannot_be_read_is_still_the_service_manager():
    # Arrange
    base = {1: proc(1, 0, None)}
    known = {**base, 100: proc(100, 1, "/bin/bash", "bash", "/h/me/jobs/sync.sh")}
    # Act
    traced = tracing.attribute(base, known, seconds=1.0, home="/h/me", own_pid=999)
    # Assert
    assert [(s.who, s.pid, s.count) for s in traced.spawners] == [("bash sync.sh (a job pid 1 starts)", None, 1)]


def test_a_program_that_only_shares_a_service_managers_name_is_named_like_any_other():
    # Arrange: somebody's own `init --user`, which is not pid 1 and is not systemd
    base = {1: proc(1, 0, "/sbin/launchd", "launchd"),
            777: proc(777, 1, "/usr/local/bin/init", "init", "--user", "build-agent")}
    known = {**base, 900: proc(900, 777, "/usr/bin/git", "git", "fetch")}
    # Act
    traced = tracing.attribute(base, known, seconds=1.0, home="/h/me", own_pid=999)
    # Assert
    assert [(s.who, s.pid, s.count) for s in traced.spawners] == [("init --user build-agent", 777, 1)]


def test_busybox_init_is_a_service_manager_and_another_busybox_program_is_not():
    # Arrange: read as root, BusyBox's init is the program `busybox` run under the name init
    job = {100: proc(100, 1, "/bin/busybox", "crond", "-f"), 101: proc(101, 100, "/usr/bin/rsync", "rsync")}
    as_init = {1: proc(1, 0, "/bin/busybox", "init")}
    as_shell = {1: proc(1, 0, "/bin/busybox", "sh", "/entrypoint.sh")}
    # Act
    managed = tracing.attribute(as_init, {**as_init, **job}, seconds=1.0, home="/h/me", own_pid=999)
    plain = tracing.attribute(as_shell, {**as_shell, **job}, seconds=1.0, home="/h/me", own_pid=999)
    # Assert
    assert [(s.who, s.pid, s.count) for s in managed.spawners] == [("crond -f (a job init starts)", None, 2)]
    assert [(s.who, s.pid, s.count) for s in plain.spawners] == [("sh entrypoint.sh", 1, 2)]


def test_a_program_that_only_calls_itself_a_users_systemd_is_named_like_any_other():
    # Arrange: the first argument is whatever a process says it is; its program is not
    base = {1: proc(1, 0, "/usr/lib/systemd/systemd", "/sbin/init"),
            500: proc(500, 1, "/home/me/bin/poller", "systemd", "--user")}
    known = {**base, 600: proc(600, 500, "/bin/ps", "ps")}
    # Act
    traced = tracing.attribute(base, known, seconds=1.0, home="/h/me", own_pid=999)
    # Assert
    assert [(s.who, s.pid, s.count) for s in traced.spawners] == [("systemd --user", 500, 1)]

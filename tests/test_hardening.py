"""What culprit does with text and files it did not make itself.

A process chooses its own name and arguments, and anything that can write to the state directory
chooses what is in it. None of that may reach the terminal as control characters, pass a secret
off as a path, send a write somewhere else, or move the blame for a process to the wrong parent.
"""

import re

import pytest

from culprit import actions, cli, diagnose, label, sample
from culprit import trace as tracing
from culprit.trace import Proc

ESC = "\x1b"
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
SECRET = "hunter2TOK/ENabcDEF1234567890ZZ"  # made up; a slash is a legal base64 character


def proc(pid, ppid, path, *argv):
    return Proc(pid=pid, ppid=ppid, path=path, argv=list(argv) or None)


def planted(tmp_path, name):
    """A state directory where `name` is a link to a file outside it."""
    outside = tmp_path / "outside.txt"
    outside.write_text("keep me")
    state = tmp_path / "state"
    state.mkdir()
    (state / name).symlink_to(outside)
    return state, outside


# The state files


@pytest.mark.parametrize("name", ["history.tmp", "history.jsonl"])
def test_history_is_never_written_through_a_link(tmp_path, name):
    # Arrange
    state, outside = planted(tmp_path, name)
    path = state / "history.jsonl"
    # Act
    sample.save({"at": 1}, path)
    # Assert
    assert outside.read_text() == "keep me"
    assert [row["at"] for row in sample.load(path)] == [1] and not path.is_symlink()


def test_a_save_that_fails_leaves_no_temporary_file(tmp_path, monkeypatch):
    # Arrange
    def fail(*args):
        raise OSError("disk full")

    monkeypatch.setattr(sample.os, "replace", fail)
    # Act
    with pytest.raises(OSError):
        sample.save({"at": 1}, tmp_path / "history.jsonl")
    # Assert
    assert list(tmp_path.iterdir()) == []


def test_the_action_log_is_never_written_through_a_link(tmp_path):
    # Arrange
    state, outside = planted(tmp_path, "actions.jsonl")
    entry = {"stage": "planned", "kind": "back-off", "target": "status poll", "why": "6 ps a second"}
    # Act
    with pytest.raises(actions.Refused, match="symbolic link"):
        actions.add(entry, state / "actions.jsonl", now=1)
    # Assert
    assert outside.read_text() == "keep me"


def test_log_add_exits_4_when_the_log_is_a_link(tmp_path, monkeypatch, capsys):
    # Arrange
    state, outside = planted(tmp_path, "actions.jsonl")
    monkeypatch.setenv("CULPRIT_STATE_DIR", str(state))
    # Act
    code = cli.main(["log", "add", "--stage", "planned", "--kind", "back-off", "--target", "status poll", "--why", "6 ps a second"])
    # Assert
    assert code == 4 and "symbolic link" in capsys.readouterr().err and outside.read_text() == "keep me"


# Control characters


def test_a_control_character_is_shown_as_a_question_mark():
    # Act / Assert
    assert label.program(f"/tmp/evil{ESC}[2Kname") == "evil?[2Kname"
    assert label.clean("bell\x07 csi\x9b del\x7f") == "bell? csi? del?"


@pytest.mark.parametrize("made", [
    label.program(f"/tmp/evil{ESC}[2Kname"),
    label.app_of(f"/Applications/Evil{ESC}]0;title\x07.app/Contents/MacOS/x"),
    label.describe(f"/Applications/Evil{ESC}[31m.app/Contents/MacOS/Evil", ["Evil"], home="/h"),
    label.describe("/usr/bin/python3", [f"python3{ESC}[2K", "-c", "pass"], home="/h"),
    label.describe(f"/tmp/evil{ESC}[2K", None, home="/h"),
    label.describe("/usr/bin/tool", ["tool", f"arg{ESC}[1A\x9b2K\x7f"], home="/h"),
    sample.family("/tmp/evil\x07", f"/Applications/Own{ESC}er.app/Contents/MacOS/Owner"),
])
def test_a_name_made_from_a_process_holds_no_control_characters(made):
    # Assert
    assert made and not CONTROL.search(made)


def test_a_stored_sample_is_shown_without_control_characters(capsys):
    # Arrange: a row as another writer of the history file could have left it
    row = {"at": 1000, "cpu": {"user": 20.0, "system": 5.0, "idle": 75.0}, "disk": {"free_gb": 100.0, "total_gb": 500.0},
           "memory": {"free_gb": 9.0, "compressed_gb": 1.0, "stored_gb": 2.0, "swap_used_gb": 0.0, "swap_total_gb": 1.0, "pressure": 1},
           "by_program": {"memory_gb": {f"Evil{ESC}[2K.app": 12.0}},
           "spawns": {"per_second": 2.0, "spawners": [
               {"who": f"zsh{ESC}[1A\n[worse] a forged finding", "per_second": 4.0, "programs": {f"ps{ESC}[2K": 3}}]}}
    # Act
    cli.show_sample(row)
    # Assert: the summary, three lists, the heading and one spawner, and no line of the row's own
    out = capsys.readouterr().out
    assert not CONTROL.search(out.replace("\n", "")) and len(out.splitlines()) == 6


def test_a_finding_and_a_logged_action_are_shown_without_control_characters():
    # Arrange
    finding = diagnose.Finding("worse", "Something grew.", f"Evil{ESC}[2K.app", "12 GB\n[better] forged")
    row = {"at": 1, "stage": "applied", "kind": f"back-off{ESC}[2K", "target": f"poll{ESC}]0;t\x07", "why": "w\nforged",
           "change": f"c{ESC}[1A", "undo": "u\r", "before": 6.0, "after": 1.0, "unit": f"a second{ESC}"}
    # Act
    shown, logged = finding.line(), actions.line(row)
    # Assert: one line for the finding; a head, a why, a what and an undo for the action
    assert not CONTROL.search(shown) and len(logged.splitlines()) == 4
    assert not CONTROL.search(logged.replace("\n", ""))


# Secrets that hold a slash


@pytest.mark.parametrize("words, expected", [
    (["tool", SECRET], ["tool", label.HIDDEN]),
    (["tool", "--value", SECRET], ["tool", "--value", label.HIDDEN]),
    (["curl", "https://files.example.com/get?X-Signature=hunter2ABCdef1234567890xyzQ"],
     ["curl", f"https://files.example.com/get?{label.HIDDEN}"]),
])
def test_redact_hides_a_secret_that_holds_a_slash(words, expected):
    # Act / Assert
    assert label.redact(words) == expected


def test_redact_still_keeps_what_is_written_as_a_path():
    # Arrange: each long enough, with a digit, to read as a token if it were not a path
    words = ["python", "/Users/someone/projects/release2026/run_everything", "./scripts/build-everything-2026/run",
             "../another-long-folder-2026/bin/run", "~/projects/a-long-folder-2026/run",
             "src/culprit/handlers/release2026/main.py", "DATA_DIR=/var/lib/service2/data/store"]
    # Act / Assert
    assert label.redact(words) == words


# A pid given to a second process during the watch


def watch(tables, reads, seconds=3.0):
    """Run `observe` over made-up looks at the process table. `reads[pid]` is what each successive
    read of that pid returns; the last one repeats. Time moves half a second a look."""
    looks = {"n": 0}

    def list_pids():
        looks["n"] += 1
        return tables[min(looks["n"] - 1, len(tables) - 1)]

    def read(pid):
        return reads[pid].pop(0) if len(reads[pid]) > 1 else reads[pid][0]

    now = {"t": 0.0}

    def clock():
        now["t"] += 0.5
        return now["t"]

    return tracing.observe(seconds, list_pids=list_pids, read_proc=read, clock=clock, sleep=lambda s: None)


LONG_LIVED = {1: [proc(1, 0, "/sbin/launchd")], 5: [proc(5, 1, "/bin/zsh", "zsh")], 6: [proc(6, 1, "/usr/bin/tmux", "tmux")]}


def test_a_reused_pid_is_charged_to_its_new_parent():
    # Arrange: zsh starts pid 7, it exits, and before the next look tmux is given the same number
    tables = [{1, 5, 6}, {1, 5, 6, 7}, {1, 5, 6, 7}, {1, 5, 6}]
    reads = {**LONG_LIVED, 7: [proc(7, 5, "/bin/ls", "ls"), proc(7, 6, "/bin/ps", "ps")]}
    # Act
    base, known, elapsed = watch(tables, reads)
    traced = tracing.attribute(base, known, elapsed, home="/h", own_pid=999, kernel_parent=None)
    # Assert
    assert known[7].ppid == 6 and known[7].path == "/bin/ps"
    assert [spawner.pid for spawner in traced.spawners] == [6]


@pytest.mark.parametrize("adopter", [1, 5])
def test_a_process_adopted_when_its_parent_exits_stays_charged_to_who_started_it(adopter):
    # Arrange: zsh starts sh (8), sh starts sleep (9) and exits; sleep is adopted by pid 1 or by a subreaper
    tables = [{1, 5, 6}, {1, 5, 6, 8, 9}, {1, 5, 6, 9}, {1, 5, 6, 9}]
    reads = {**LONG_LIVED, 8: [proc(8, 5, "/bin/sh", "sh")],
             9: [proc(9, 8, "/bin/sleep", "sleep"), proc(9, 8, "/bin/sleep", "sleep"), proc(9, adopter, "/bin/sleep", "sleep")]}
    # Act
    base, known, elapsed = watch(tables, reads)
    traced = tracing.attribute(base, known, elapsed, home="/h", own_pid=999, kernel_parent=None)
    # Assert
    assert known[9].ppid == 8
    assert [(spawner.pid, spawner.count) for spawner in traced.spawners] == [(5, 2)]


def test_a_process_that_vanishes_mid_read_keeps_its_parent():
    # Arrange: the second read of pid 7 finds nothing, as it does when the process has just exited
    tables = [{1, 5, 6}, {1, 5, 6, 7}, {1, 5, 6}]
    reads = {**LONG_LIVED, 7: [proc(7, 5, "/bin/ls", "ls"), Proc(pid=7, ppid=None, path=None, argv=None)]}
    # Act
    _base, known, _elapsed = watch(tables, reads)
    # Assert
    assert known[7].ppid == 5 and known[7].path == "/bin/ls"

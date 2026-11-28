import argparse
import json

import pytest

from culprit import cli, sample
from culprit import trace as tracing


@pytest.mark.parametrize("text, seconds", [("30", 30.0), ("90s", 90.0), ("20m", 1200.0), ("2h", 7200.0)])
def test_lengths_of_time(text, seconds):
    assert cli._seconds(text) == seconds


def test_a_bad_length_of_time_is_refused():
    with pytest.raises(argparse.ArgumentTypeError):
        cli._seconds("soon")


def test_report_with_no_samples_says_how_to_take_one(tmp_path, monkeypatch, capsys):
    # Arrange
    monkeypatch.setenv("CULPRIT_STATE_DIR", str(tmp_path))
    # Act
    code = cli.main(["report"])
    # Assert
    assert code == 1 and "culprit sample" in capsys.readouterr().err


def test_report_exits_2_when_something_got_worse(tmp_path, monkeypatch, capsys):
    # Arrange: two samples an hour apart with memory pressure in the second
    monkeypatch.setenv("CULPRIT_STATE_DIR", str(tmp_path))
    row = {"cpu": {"user": 20.0, "system": 5.0, "idle": 75.0}, "disk": {"free_gb": 100.0, "total_gb": 500.0},
           "spawns": {"per_second": 2.0, "spawners": []}, "by_program": {"memory_gb": {"Browser.app": 12.0}}}
    calm = {"free_gb": 9.0, "compressed_gb": 1.0, "stored_gb": 2.0, "swap_used_gb": 0.0, "swap_total_gb": 1.0, "pressure": 1}
    sample.save({**row, "at": 1000, "memory": calm})
    sample.save({**row, "at": 4600, "memory": {**calm, "pressure": 2}})
    # Act
    code = cli.main(["report"])
    # Assert
    out = capsys.readouterr().out
    assert code == 2 and "[worse] macOS reports memory pressure." in out and "Browser.app" in out


def traced(**more):
    return tracing.Trace(seconds=2.0, started=1, by_program={"ps": 1},
                         spawners=[tracing.Spawner(who="python3 poller.py", pid=10, count=1, programs={"ps": 1})],
                         commands={"ps -p 1": 1}, **more)


def test_trace_json_says_how_it_watched_beside_the_keys_it_always_had(monkeypatch, capsys):
    # Arrange
    monkeypatch.setattr(tracing, "trace", lambda seconds: traced(feed=tracing.EVENTS, lost=2))
    # Act
    code = cli.main(["trace", "-s", "2", "--json"])
    # Assert
    row = json.loads(capsys.readouterr().out)
    assert code == 0 and row == {
        "seconds": 2.0, "started": 1, "per_second": 0.5, "by_program": {"ps": 1},
        "spawners": [{"who": "python3 poller.py", "pid": 10, "count": 1, "programs": {"ps": 1}}],
        "commands": {"ps -p 1": 1}, "feed": "events", "events_lost": 2}


def test_trace_says_when_the_kernel_dropped_events_and_says_nothing_when_it_did_not(monkeypatch, capsys):
    # Arrange
    results = [traced(feed=tracing.EVENTS, lost=2), traced(feed=tracing.EVENTS), traced()]
    monkeypatch.setattr(tracing, "trace", lambda seconds: results.pop(0))
    # Act
    cli.main(["trace", "-s", "2"])
    lossy = capsys.readouterr().out
    cli.main(["trace", "-s", "2"])
    whole = capsys.readouterr().out
    cli.main(["trace", "-s", "2"])
    polled = capsys.readouterr().out
    # Assert: the text is the same however it watched, with one more line when the count is a floor
    assert "The kernel dropped events 2 times" in lossy and "at least" in lossy
    assert whole == polled and "dropped" not in whole

"""
Unit tests for PeriodicTaskWorker (concurrency, lifecycle, exception containment).
"""

import sys
import time
from pathlib import Path
import pytest

server_dir = str(Path(__file__).resolve().parent.parent / "server")
if server_dir not in sys.path:
    sys.path.insert(0, server_dir)

from scheduler import PeriodicTaskWorker


def test_worker_lifecycle():
    counter = {"count": 0}

    def increment():
        counter["count"] += 1

    worker = PeriodicTaskWorker(interval_seconds=0.02, task_func=increment, name="test-worker")
    assert worker.is_running is False

    worker.start()
    assert worker.is_running is True

    # Let it run for multiple ticks
    time.sleep(0.15)

    stopped = worker.stop(timeout=1.0)
    assert stopped is True
    assert worker.is_running is False
    assert counter["count"] >= 2


def test_worker_exception_containment():
    """Verify that exceptions raised in task_func do not terminate the background loop."""
    runs = {"count": 0}

    def failing_task():
        runs["count"] += 1
        raise RuntimeError("Simulated transient error")

    worker = PeriodicTaskWorker(interval_seconds=0.02, task_func=failing_task, name="fail-worker")
    worker.start()

    time.sleep(0.15)

    assert worker.is_running is True
    worker.stop()
    assert runs["count"] >= 2


def test_worker_context_manager():
    counter = {"count": 0}

    def increment():
        counter["count"] += 1

    with PeriodicTaskWorker(interval_seconds=0.05, task_func=increment, name="ctx-worker") as w:
        assert w.is_running is True
        time.sleep(0.12)

    assert w.is_running is False
    assert counter["count"] >= 1

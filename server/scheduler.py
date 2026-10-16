"""
Thread-safe Periodic Task Scheduler for TuxCut.
Provides deterministic lifecycle management, exception containment, context-manager support,
and zero-dependency background execution using Python standard threading.
"""

import time
import logging
import threading
from typing import Callable, Any, Optional

logger = logging.getLogger("tuxcut-scheduler")


class PeriodicTaskWorker:
    """
    A robust, standard-library periodic background worker.
    Ensures exceptions in task_func do not terminate the background loop,
    and provides deterministic, clean shutdown with timeouts.
    """

    def __init__(self, interval_seconds: float, task_func: Callable[[], Any], name: str = "tuxcut-worker"):
        self.interval = max(0.01, float(interval_seconds))
        self.task_func = task_func
        self.name = name
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._is_running = False

    def start(self) -> None:
        """Start the background periodic thread."""
        with self._lock:
            if self._is_running:
                logger.warning("PeriodicTaskWorker '%s' is already running", self.name)
                return
            self._stop_event.clear()
            self._is_running = True
            self._thread = threading.Thread(target=self._run_loop, name=self.name, daemon=True)
            self._thread.start()
            logger.info("Started PeriodicTaskWorker '%s' with interval %.2fs", self.name, self.interval)

    def stop(self, timeout: float = 3.0) -> bool:
        """
        Request graceful shutdown and wait up to timeout seconds.
        Returns True if thread stopped cleanly, False if timed out.
        """
        with self._lock:
            if not self._is_running:
                return True
            self._stop_event.set()
            self._is_running = False

        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=timeout)
            stopped = not self._thread.is_alive()
            if stopped:
                logger.info("PeriodicTaskWorker '%s' stopped cleanly", self.name)
            else:
                logger.warning("PeriodicTaskWorker '%s' did not stop within %.1fs timeout", self.name, timeout)
            return stopped
        return True

    @property
    def is_running(self) -> bool:
        return self._is_running and self._thread is not None and self._thread.is_alive()

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            # Wait for next interval or immediate exit if stopped
            if self._stop_event.wait(self.interval):
                break

            try:
                self.task_func()
            except Exception as e:
                # Exception containment: do not crash thread
                logger.error("Error executing periodic task '%s': %s", self.name, e, exc_info=True)

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.stop()

"""Real-time filesystem watcher using watchdog with automatic polling fallback."""

from __future__ import annotations

import logging
import os
import threading
import time
from pathlib import Path
from typing import Any, Callable

from .scanner import should_exclude_path

logger = logging.getLogger(__name__)

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
    HAS_WATCHDOG = True
except ImportError:  # pragma: no cover
    HAS_WATCHDOG = False
    FileSystemEventHandler = object  # type: ignore[assignment,misc]
    Observer = None  # type: ignore[assignment]


FileEventCallback = Callable[[str, str], None]  # (file_path, event_kind)


class FileSystemWatcher:
    """Watches download/staging directories for file create, rename/move, and modify events."""

    def __init__(
        self,
        watch_dirs: list[str],
        callback: FileEventCallback,
        *,
        exclude_dirs: list[str] | None = None,
        debounce_seconds: float = 0.5,
        poll_interval: float = 1.0,
    ) -> None:
        self.watch_dirs = [str(Path(d).resolve()) for d in watch_dirs if d and Path(d).exists()]
        self.callback = callback
        self.exclude_dirs = list(exclude_dirs or [])
        self.debounce_seconds = float(debounce_seconds)
        self.poll_interval = max(0.25, float(poll_interval))
        self.paused = False
        self.running = False
        self.backend = "watchdog" if HAS_WATCHDOG else "polling"

        self._lock = threading.Lock()
        self._last_seen_event: dict[str, float] = {}
        self._observer: Any = None
        self._stop_event = threading.Event()
        self._poll_thread: threading.Thread | None = None

    def _emit(self, raw_path: str, kind: str) -> None:
        if self.paused or not raw_path:
            return
        if should_exclude_path(raw_path, self.exclude_dirs):
            return
        path_obj = Path(raw_path)
        if path_obj.is_dir():
            return
        now = time.monotonic()
        key = str(path_obj).lower()
        with self._lock:
            prev = self._last_seen_event.get(key, 0.0)
            if now - prev < self.debounce_seconds:
                return
            self._last_seen_event[key] = now
            if len(self._last_seen_event) > 5000:
                cutoff = now - 60.0
                self._last_seen_event = {k: v for k, v in self._last_seen_event.items() if v >= cutoff}
        try:
            self.callback(str(path_obj), kind)
        except Exception as exc:
            logger.warning("Watcher callback error for %s: %s", raw_path, exc)

    def start(self) -> None:
        if self.running:
            return
        self._stop_event.clear()
        self.running = True
        if HAS_WATCHDOG and Observer is not None and self.watch_dirs:
            watcher = self

            class _Handler(FileSystemEventHandler):
                def on_created(self, event):
                    if not event.is_directory:
                        watcher._emit(os.fsdecode(event.src_path), "created")

                def on_modified(self, event):
                    if not event.is_directory:
                        watcher._emit(os.fsdecode(event.src_path), "modified")

                def on_moved(self, event):
                    if not event.is_directory:
                        watcher._emit(os.fsdecode(event.dest_path), "renamed")

            observer = Observer()
            handler = _Handler()
            for directory in self.watch_dirs:
                observer.schedule(handler, directory, recursive=True)
            observer.start()
            self._observer = observer
            self.backend = "watchdog"
        else:
            self.backend = "polling"
            t = threading.Thread(target=self._poll_loop, daemon=True)
            self._poll_thread = t
            t.start()

    def _snapshot(self) -> dict[str, tuple[int, float]]:
        snap: dict[str, tuple[int, float]] = {}
        for directory in self.watch_dirs:
            for root, dirs, files in os.walk(directory):
                if should_exclude_path(root, self.exclude_dirs):
                    dirs[:] = []
                    continue
                for fname in files:
                    fpath = os.path.join(root, fname)
                    if should_exclude_path(fpath, self.exclude_dirs):
                        continue
                    try:
                        st = os.stat(fpath)
                        snap[fpath] = (st.st_size, st.st_mtime)
                    except OSError:
                        continue
        return snap

    def _poll_loop(self) -> None:
        known = self._snapshot()
        while not self._stop_event.is_set():
            self._stop_event.wait(self.poll_interval)
            if self._stop_event.is_set() or self.paused:
                continue
            current = self._snapshot()
            for fpath, sig in current.items():
                if fpath not in known:
                    self._emit(fpath, "created")
                elif known[fpath] != sig:
                    self._emit(fpath, "modified")
            known = current

    def stop(self) -> None:
        self.running = False
        self._stop_event.set()
        if self._observer is not None:
            try:
                self._observer.stop()
                self._observer.join(timeout=3.0)
            except Exception:
                pass
            self._observer = None
        if self._poll_thread is not None and self._poll_thread.is_alive():
            self._poll_thread.join(timeout=2.0)
            self._poll_thread = None

    def pause(self) -> None:
        self.paused = True

    def resume(self) -> None:
        self.paused = False

    def active_watcher_count(self) -> int:
        return 0 if (self.paused or not self.running) else len(self.watch_dirs)

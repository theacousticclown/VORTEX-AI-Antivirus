import threading
from pathlib import Path
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer
from vortex.scanner import scan_file
from vortex.storage import save_scan

_lock = threading.Lock()
_observer = None
_current_path = None

class ScanHandler(FileSystemEventHandler):
    def on_created(self, event):
        if not event.is_directory:
            self.inspect(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.inspect(event.src_path)

    def inspect(self, path):
        result = scan_file(path)
        if result:
            save_scan(result)

def start_monitor(path):
    global _observer, _current_path
    target = Path(path).expanduser()
    if not target.is_dir():
        raise ValueError("Choose an existing directory.")
    with _lock:
        if _observer and _observer.is_alive():
            raise RuntimeError("A monitor is already running.")
        _observer = Observer()
        _observer.schedule(ScanHandler(), str(target.resolve()), recursive=True)
        _observer.start()
        _current_path = str(target.resolve())

def stop_monitor():
    global _observer, _current_path
    with _lock:
        if _observer:
            _observer.stop()
            _observer.join(timeout=3)
            _observer = None
        _current_path = None

def monitor_status():
    with _lock:
        return {"running": bool(_observer and _observer.is_alive()), "path": _current_path}

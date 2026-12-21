import argparse
import json
import signal
import sys
import time
from pathlib import Path
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer
from vortex.scanner import scan_file
from vortex.storage import initialize_db, save_scan
from vortex.quarantine import quarantine_file

class ProtectionHandler(FileSystemEventHandler):
    def __init__(self, auto_quarantine=False, threshold=85):
        self.auto_quarantine = auto_quarantine
        self.threshold = threshold

    def on_created(self, event):
        if not event.is_directory:
            self.inspect(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self.inspect(event.src_path)

    def inspect(self, path):
        time.sleep(0.4)
        result = scan_file(path)
        if not result:
            return
        save_scan(result)
        print(json.dumps(result, ensure_ascii=False), flush=True)
        if self.auto_quarantine and result["risk_score"] >= self.threshold:
            try:
                quarantine_file(path)
                print(json.dumps({"event": "quarantined", "path": path}), flush=True)
            except (OSError, ValueError, FileExistsError) as exc:
                print(json.dumps({"event": "quarantine_failed", "path": path, "error": str(exc)}), flush=True)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--watch", required=True)
    parser.add_argument("--auto-quarantine", action="store_true")
    parser.add_argument("--threshold", type=int, default=85)
    args = parser.parse_args()
    target = Path(args.watch).expanduser().resolve()
    if not target.is_dir():
        raise SystemExit("Watch path must be an existing directory.")
    initialize_db()
    observer = Observer()
    observer.schedule(ProtectionHandler(args.auto_quarantine, args.threshold), str(target), recursive=True)
    observer.start()
    print(json.dumps({"status": "protected", "directory": str(target), "auto_quarantine": args.auto_quarantine}), flush=True)
    def shutdown(signum=None, frame=None):
        observer.stop()
    signal.signal(signal.SIGINT, shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, shutdown)
    try:
        while observer.is_alive():
            observer.join(1)
    finally:
        observer.stop()
        observer.join()

if __name__ == "__main__":
    main()

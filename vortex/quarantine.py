import hashlib
import shutil
from pathlib import Path
from datetime import datetime
from vortex.storage import add_quarantine, get_quarantine_item, deactivate_quarantine

VAULT = Path.home() / ".vortex" / "vault"

def quarantine_file(path):
    source = Path(path).expanduser()
    if not source.is_file() or source.is_symlink():
        raise ValueError("Only regular files can be quarantined.")
    VAULT.mkdir(parents=True, exist_ok=True)
    data = source.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    destination = VAULT / (digest + ".vtx")
    if destination.exists():
        raise FileExistsError("A file with the same hash is already quarantined.")
    shutil.move(str(source), str(destination))
    return add_quarantine(str(source.resolve()), str(destination), digest, datetime.utcnow().isoformat(timespec="seconds") + "Z")

def restore_file(item_id):
    item = get_quarantine_item(item_id)
    if not item:
        return False
    source = Path(item["stored_path"])
    destination = Path(item["original_path"])
    if not source.is_file() or destination.exists():
        return False
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(source), str(destination))
    deactivate_quarantine(item_id)
    return True

import hashlib
import math
from functools import lru_cache
from pathlib import Path
from datetime import datetime
from vortex.ml import predict_malware

DANGEROUS_EXTENSIONS = {".scr", ".pif", ".com", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat", ".cmd", ".ps1", ".jar"}
DOUBLE_EXTENSIONS = {".pdf.exe", ".doc.exe", ".docx.exe", ".jpg.exe", ".png.exe", ".txt.exe"}
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
RULES_DIR = Path(__file__).resolve().parent.parent / "rules"

def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()

def entropy(data):
    if not data:
        return 0.0
    counts = [data.count(bytes([value])) for value in range(256)]
    total = len(data)
    return -sum((count / total) * math.log2(count / total) for count in counts if count)

@lru_cache(maxsize=1)
def load_yara_rules():
    try:
        import yara
        rule_files = {path.stem: str(path) for path in RULES_DIR.glob("*.yar")}
        return yara.compile(filepaths=rule_files) if rule_files else None
    except (ImportError, Exception):
        return None

def analyze_bytes(data, filename):
    name = Path(filename).name
    suffix = Path(name).suffix.lower()
    reasons = []
    score = 0
    digest = sha256_bytes(data)
    if EICAR in data:
        score = 100
        reasons.append("EICAR antivirus test signature detected")
    if any(name.lower().endswith(ext) for ext in DOUBLE_EXTENSIONS):
        score += 45
        reasons.append("Executable extension disguised by a document or image extension")
    if suffix in DANGEROUS_EXTENSIONS:
        score += 20
        reasons.append("File type can execute scripts or programs")
    if data and entropy(data) > 7.7:
        score += 15
        reasons.append("High byte entropy; may indicate packing or encryption")
    if data[:2] == b"MZ":
        score += 10
        reasons.append("Windows PE executable format")
    rules = load_yara_rules()
    yara_matches = []
    if rules:
        try:
            yara_matches = [match.rule for match in rules.match(data=data)]
            if yara_matches:
                score += 55
                reasons.append("YARA rules matched: " + ", ".join(yara_matches))
        except Exception:
            reasons.append("YARA scan could not complete")
    model_result = None
    try:
        model_result = predict_malware(data, name)
        if model_result:
            score = max(score, round(model_result["probability"] * 100))
            reasons.append("Trained ML probability: " + str(round(model_result["probability"] * 100, 1)) + "%")
    except Exception:
        reasons.append("ML model inference unavailable")
    score = min(score, 100)
    severity = "Critical" if score >= 80 else "High" if score >= 55 else "Medium" if score >= 25 else "Low"
    return {"filename": name, "sha256": digest, "size_bytes": len(data), "risk_score": score, "severity": severity, "status": "Suspicious" if score >= 25 else "No known indicators", "reasons": "; ".join(reasons) if reasons else "No configured indicators matched", "yara_matches": yara_matches, "ml_prediction": model_result, "scanned_at": datetime.utcnow().isoformat(timespec="seconds") + "Z"}

def scan_upload(data, filename):
    return analyze_bytes(data, filename)

def scan_file(path):
    file_path = Path(path)
    try:
        if not file_path.is_file() or file_path.is_symlink():
            return None
        data = file_path.read_bytes()
        result = analyze_bytes(data, file_path.name)
        result["path"] = str(file_path.resolve())
        return result
    except OSError:
        return None

def scan_path(path, recursive=True, max_files=5000):
    root = Path(path).expanduser()
    if root.is_file():
        result = scan_file(root)
        return [result] if result else []
    if not root.is_dir():
        raise ValueError("The selected path is not an accessible file or directory.")
    iterator = root.rglob("*") if recursive else root.iterdir()
    results = []
    for candidate in iterator:
        if len(results) >= max_files:
            break
        if candidate.is_file() and not candidate.is_symlink():
            result = scan_file(candidate)
            if result:
                results.append(result)
    return results

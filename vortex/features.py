import math
from pathlib import Path

FEATURE_NAMES = ["file_size", "entropy", "is_pe", "section_count", "import_count", "export_count", "resource_count", "has_debug", "has_tls", "suspicious_import_count"]
SUSPICIOUS_IMPORTS = {"VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread", "WinExec", "ShellExecuteA", "ShellExecuteW", "URLDownloadToFileA", "InternetOpenA", "InternetReadFile", "RegSetValueExA", "SetWindowsHookExA"}

def byte_entropy(data):
    if not data:
        return 0.0
    total = len(data)
    return -sum((count / total) * math.log2(count / total) for count in (data.count(bytes([i])) for i in range(256)) if count)

def extract_features(data, filename="sample.bin"):
    features = {"file_size": len(data), "entropy": byte_entropy(data), "is_pe": int(data[:2] == b"MZ"), "section_count": 0, "import_count": 0, "export_count": 0, "resource_count": 0, "has_debug": 0, "has_tls": 0, "suspicious_import_count": 0}
    if data[:2] != b"MZ":
        return [features[name] for name in FEATURE_NAMES]
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=False)
        features["section_count"] = len(pe.sections)
        if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            imports = [entry.name.decode(errors="ignore") for library in pe.DIRECTORY_ENTRY_IMPORT for entry in library.imports if entry.name]
            features["import_count"] = sum(len(library.imports) for library in pe.DIRECTORY_ENTRY_IMPORT)
            features["suspicious_import_count"] = sum(name in SUSPICIOUS_IMPORTS for name in imports)
        if hasattr(pe, "DIRECTORY_ENTRY_EXPORT"):
            features["export_count"] = len(pe.DIRECTORY_ENTRY_EXPORT.symbols)
        if hasattr(pe, "DIRECTORY_ENTRY_RESOURCE"):
            features["resource_count"] = len(pe.DIRECTORY_ENTRY_RESOURCE.entries)
        features["has_debug"] = int(bool(pe.OPTIONAL_HEADER.DATA_DIRECTORY[6].Size))
        features["has_tls"] = int(bool(pe.OPTIONAL_HEADER.DATA_DIRECTORY[9].Size))
    except Exception:
        pass
    return [features[name] for name in FEATURE_NAMES]

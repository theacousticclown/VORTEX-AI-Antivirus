from vortex.scanner import analyze_bytes

def test_clean_text_has_no_known_indicators():
    result = analyze_bytes(b"hello world", "notes.txt")
    assert result["risk_score"] == 0
    assert result["status"] == "No known indicators"

def test_windows_executable_is_flagged():
    result = analyze_bytes(b"MZ" + b"sample executable data", "sample.exe")
    assert result["risk_score"] >= 25
    assert result["severity"] in {"Medium", "High", "Critical"}

def test_double_extension_is_flagged():
    result = analyze_bytes(b"sample", "invoice.pdf.exe")
    assert result["risk_score"] >= 45

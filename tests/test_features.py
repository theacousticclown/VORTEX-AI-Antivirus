from vortex.features import FEATURE_NAMES, extract_features

def test_feature_vector_has_expected_shape():
    vector = extract_features(b"plain text sample", "sample.txt")
    assert len(vector) == len(FEATURE_NAMES)
    assert vector[2] == 0

def test_pe_header_feature_is_detected():
    vector = extract_features(b"MZ" + b"0" * 100, "sample.exe")
    assert vector[2] == 1

from pathlib import Path
import joblib
from vortex.features import FEATURE_NAMES, extract_features

MODEL_PATH = Path(__file__).resolve().parent.parent / "models" / "vortex_rf.joblib"

def predict_malware(data, filename):
    if not MODEL_PATH.is_file():
        return None
    model = joblib.load(MODEL_PATH)
    vector = extract_features(data, filename)
    probability = float(model.predict_proba([vector])[0][1])
    return {"probability": probability, "prediction": "malicious" if probability >= 0.5 else "benign", "model": "RandomForest"}

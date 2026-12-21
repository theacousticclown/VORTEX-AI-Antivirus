import argparse
from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, roc_auc_score
from sklearn.model_selection import train_test_split
from vortex.features import FEATURE_NAMES

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", required=True)
    parser.add_argument("--output", default="models/vortex_rf.joblib")
    args = parser.parse_args()
    data = pd.read_csv(args.dataset)
    required = FEATURE_NAMES + ["label"]
    missing = [name for name in required if name not in data.columns]
    if missing:
        raise SystemExit("Dataset is missing columns: " + ", ".join(missing))
    data = data[required].dropna()
    labels = data["label"].astype(int)
    if labels.nunique() != 2:
        raise SystemExit("The training dataset must contain both labels 0 and 1.")
    x_train, x_test, y_train, y_test = train_test_split(data[FEATURE_NAMES], labels, test_size=0.2, random_state=42, stratify=labels)
    model = RandomForestClassifier(n_estimators=300, max_depth=18, class_weight="balanced", random_state=42, n_jobs=-1)
    model.fit(x_train, y_train)
    probabilities = model.predict_proba(x_test)[:, 1]
    predictions = model.predict(x_test)
    print(classification_report(y_test, predictions, target_names=["benign", "malicious"]))
    print("ROC-AUC:", round(roc_auc_score(y_test, probabilities), 4))
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, output)
    print("Saved model to", output)

if __name__ == "__main__":
    main()

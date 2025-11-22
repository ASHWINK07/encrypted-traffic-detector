import os
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report
import joblib

DATASET_PATH = "ml/ustc_dataset.csv"
MODEL_PATH = "ml/ustc_model.joblib"


def main():
    if not os.path.exists(DATASET_PATH):
        print(f"[ERROR] Dataset not found: {DATASET_PATH}")
        return

    df = pd.read_csv(DATASET_PATH)
    print("[INFO] Loaded dataset:", df.shape)

    if "label" not in df.columns:
        print("[ERROR] 'label' column missing from dataset")
        return

    # y = label (0 = benign, 1 = malware)
    y = df["label"]

    # Drop non-numeric / identifier columns
    drop_cols = [c for c in ["label", "src_ip", "dst_ip", "source_pcap"] if c in df.columns]
    X = df.drop(columns=drop_cols, errors="ignore")

    # Keep only numeric features
    X = X.select_dtypes(include=["number"]).fillna(0)

    print("[INFO] Feature matrix shape:", X.shape)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=300,
        max_depth=None,
        n_jobs=-1,
        class_weight="balanced",
        random_state=42,
    )

    print("[INFO] Training RandomForest...")
    clf.fit(X_train, y_train)

    y_pred = clf.predict(X_test)
    print("\n=== Classification Report (0=benign, 1=malware) ===")
    print(classification_report(y_test, y_pred, digits=4))

    os.makedirs("ml", exist_ok=True)
    joblib.dump({"model": clf, "feature_names": X.columns.tolist()}, MODEL_PATH)

    print(f"[SUCCESS] Model saved to {MODEL_PATH}")


if __name__ == "__main__":
    main()

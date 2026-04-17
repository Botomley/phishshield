"""
PhishShield ML Training Pipeline
─────────────────────────────────
Train a phishing URL detection model and save it for the API.

Usage:
    python train.py --data /path/to/phish.csv
    python train.py --data /path/to/phish.csv --output ../api/core/saved_models
"""

import argparse
import sys
import warnings
from pathlib import Path

import numpy as np
import pandas as pd
import joblib
import matplotlib.pyplot as plt
import seaborn as sns

from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import train_test_split, StratifiedKFold, cross_val_score
from sklearn.preprocessing import LabelEncoder, StandardScaler, MinMaxScaler
from sklearn.pipeline import Pipeline
from sklearn.metrics import (
    classification_report, accuracy_score, roc_auc_score,
    confusion_matrix, f1_score, roc_curve
)

warnings.filterwarnings("ignore")

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "api"))
try:
    from core.feature_extraction import extract_url_features
    EXTRACTOR_AVAILABLE = True
except ImportError:
    EXTRACTOR_AVAILABLE = False


def load_and_prepare(csv_path: str):
    print(f"[1/5] Loading dataset: {csv_path}")
    df = pd.read_csv(csv_path)
    print(f"      Rows: {len(df):,}  |  Cols: {len(df.columns)}")

    # Find label column
    label_col = next(
        (c for c in ["label", "Label", "phishing", "class", "Class", "target"] if c in df.columns),
        None
    )
    if not label_col:
        raise ValueError("No label column found. Expected one of: label, Label, phishing, class, target")

    # Normalise to 0/1
    y_raw = df[label_col]
    if y_raw.dtype == object:
        mapping = {
            "phishing": 1, "malicious": 1, "bad": 1, "1": 1,
            "legitimate": 0, "safe": 0, "good": 0, "0": 0,
        }
        y = y_raw.str.lower().map(mapping)
        if y.isna().any():
            le = LabelEncoder()
            y = pd.Series(le.fit_transform(y_raw))
    else:
        y = y_raw.astype(int)

    print(f"      Label split — 0 (safe): {(y==0).sum():,}  |  1 (phishing): {(y==1).sum():,}")

    # Group rare TLDs if column exists
    if "TLD" in df.columns:
        df["TLD"] = df["TLD"].fillna("other")
        counts = df["TLD"].value_counts()
        df["TLD"] = df["TLD"].apply(lambda x: x if counts.get(x, 0) >= 10 else "other")
        df = pd.get_dummies(df, columns=["TLD"], drop_first=True)

    # Build feature matrix
    drop_cols = {label_col, "url", "URL", "Url", "domain", "Domain", "id", "ID"}
    numeric_cols = [
        c for c in df.select_dtypes(include=[np.number]).columns
        if c not in drop_cols
    ]

    if len(numeric_cols) >= 5:
        print(f"      Using {len(numeric_cols)} pre-extracted numeric columns")
        X = df[numeric_cols].copy()
    elif EXTRACTOR_AVAILABLE:
        url_col = next((c for c in ["url", "URL", "Url"] if c in df.columns), None)
        if url_col is None:
            raise ValueError("No URL column found for feature extraction")
        print(f"      Extracting features from '{url_col}' column...")
        rows = []
        for i, u in enumerate(df[url_col]):
            try:
                rows.append(extract_url_features(str(u)))
            except Exception:
                rows.append({})
            if (i + 1) % 5000 == 0:
                print(f"        processed {i+1:,}/{len(df):,}")
        X = pd.DataFrame(rows).fillna(0)
        print(f"      Extracted {X.shape[1]} features")
    else:
        raise ValueError("No usable features found and feature extractor unavailable")

    # Drop NaN labels
    mask = y.notna()
    X = X[mask].reset_index(drop=True)
    y = y[mask].reset_index(drop=True).astype(int)

    # Clean X
    X = X.fillna(0).replace([np.inf, -np.inf], 0)

    # Scale numerical columns that exist in phish.csv
    num_to_scale = [c for c in ["URLLength", "DomainLength", "NoOfSubDomain", "NoOfLettersInURL"] if c in X.columns]
    if num_to_scale:
        X[num_to_scale] = MinMaxScaler().fit_transform(X[num_to_scale])

    # Drop near-zero variance
    low_var = X.var()[X.var() < 1e-8].index.tolist()
    if low_var:
        X = X.drop(columns=low_var)
        print(f"      Dropped {len(low_var)} low-variance columns")

    return X, y


def evaluate(model, X_test, y_test, name="Model"):
    y_pred  = model.predict(X_test)
    y_proba = model.predict_proba(X_test)[:, 1]
    metrics = {
        "accuracy": accuracy_score(y_test, y_pred),
        "auc":      roc_auc_score(y_test, y_proba),
        "f1":       f1_score(y_test, y_pred, average="weighted"),
    }
    print(f"\n  [{name}]")
    print(f"    Accuracy : {metrics['accuracy']*100:.2f}%")
    print(f"    AUC-ROC  : {metrics['auc']:.4f}")
    print(f"    F1       : {metrics['f1']:.4f}")
    print(classification_report(y_test, y_pred, target_names=["Safe", "Phishing"]))
    return metrics, y_pred, y_proba


def plot_confusion(y_test, y_pred, out_dir, label_names):
    cm = confusion_matrix(y_test, y_pred)
    fig, ax = plt.subplots(figsize=(5, 4))
    sns.heatmap(cm, annot=True, fmt="d", cmap="Blues",
                xticklabels=label_names, yticklabels=label_names, ax=ax)
    ax.set_xlabel("Predicted"); ax.set_ylabel("Actual")
    ax.set_title("Confusion Matrix")
    fig.tight_layout()
    fig.savefig(out_dir / "confusion_matrix.png", dpi=150)
    plt.close(fig)
    print(f"      Saved confusion_matrix.png")


def plot_roc(y_test, y_proba, auc, out_dir):
    fpr, tpr, _ = roc_curve(y_test, y_proba)
    fig, ax = plt.subplots(figsize=(5, 4))
    ax.plot(fpr, tpr, color="#667eea", lw=2, label=f"AUC = {auc:.4f}")
    ax.plot([0,1], [0,1], "--", color="#718096")
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate")
    ax.set_title("ROC Curve")
    ax.legend()
    fig.tight_layout()
    fig.savefig(out_dir / "roc_curve.png", dpi=150)
    plt.close(fig)
    print(f"      Saved roc_curve.png")


def plot_feature_importance(model, feature_names, out_dir, top_n=20):
    clf = model.named_steps.get("clf", None)
    if clf is None or not hasattr(clf, "feature_importances_"):
        return
    imp = pd.Series(clf.feature_importances_, index=feature_names).nlargest(top_n)
    fig, ax = plt.subplots(figsize=(7, 5))
    imp.sort_values().plot(kind="barh", ax=ax, color="#667eea")
    ax.set_title(f"Top {top_n} Feature Importances")
    ax.set_xlabel("Importance")
    fig.tight_layout()
    fig.savefig(out_dir / "feature_importance.png", dpi=150)
    plt.close(fig)
    print(f"      Saved feature_importance.png")


def train(csv_path: str, output_dir: str):
    X, y = load_and_prepare(csv_path)

    print(f"\n[2/5] Train/test split (80/20 stratified)")
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    print(f"      Train: {len(X_train):,}  |  Test: {len(X_test):,}")

    print(f"\n[3/5] Training candidate models")
    candidates = {
        "RandomForest": Pipeline([
            ("clf", RandomForestClassifier(
                n_estimators=200, max_depth=20, min_samples_leaf=2,
                class_weight="balanced", random_state=42, n_jobs=-1
            ))
        ]),
        "GradientBoosting": Pipeline([
            ("clf", GradientBoostingClassifier(
                n_estimators=150, learning_rate=0.1, max_depth=5, random_state=42
            ))
        ]),
        "LogisticRegression": Pipeline([
            ("scaler", StandardScaler()),
            ("clf", LogisticRegression(
                max_iter=1000, class_weight="balanced", random_state=42
            ))
        ]),
    }

    # Try XGBoost if available
    try:
        from xgboost import XGBClassifier
        candidates["XGBoost"] = Pipeline([
            ("clf", XGBClassifier(
                n_estimators=200, learning_rate=0.1, max_depth=6,
                use_label_encoder=False, eval_metric="logloss",
                random_state=42, n_jobs=-1
            ))
        ])
    except ImportError:
        pass

    best_name, best_model, best_auc = None, None, -1
    best_y_pred, best_y_proba = None, None

    for name, pipe in candidates.items():
        pipe.fit(X_train, y_train)
        metrics, y_pred, y_proba = evaluate(pipe, X_test, y_test, name)
        if metrics["auc"] > best_auc:
            best_auc = metrics["auc"]
            best_name = name
            best_model = pipe
            best_y_pred = y_pred
            best_y_proba = y_proba

    print(f"\n  ✔ Best model: {best_name}  (AUC = {best_auc:.4f})")

    print(f"\n[4/5] 5-fold cross-validation")
    cv = cross_val_score(best_model, X, y, cv=StratifiedKFold(5, shuffle=True, random_state=42),
                         scoring="roc_auc", n_jobs=-1)
    print(f"      AUC: {cv.mean():.4f} ± {cv.std():.4f}")

    print(f"\n[5/5] Saving artefacts")
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    joblib.dump(best_model, out / "phishing_model.pkl")
    joblib.dump({
        "model_name":    best_name,
        "feature_names": list(X.columns),
        "n_features":    X.shape[1],
        "auc":           best_auc,
        "cv_auc_mean":   float(cv.mean()),
        "cv_auc_std":    float(cv.std()),
        "demo":          False,
    }, out / "model_meta.pkl")

    plot_confusion(y_test, best_y_pred, out, ["Safe", "Phishing"])
    plot_roc(y_test, best_y_proba, best_auc, out)
    plot_feature_importance(best_model, list(X.columns), out)

    print(f"\n{'='*55}")
    print(f"  Model saved  : {out / 'phishing_model.pkl'}")
    print(f"  Best model   : {best_name}")
    print(f"  AUC-ROC      : {best_auc:.4f}")
    print(f"  CV AUC       : {cv.mean():.4f} ± {cv.std():.4f}")
    print(f"{'='*55}")
    print("✅  Training complete!")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="PhishShield ML Training Pipeline")
    parser.add_argument("--data",   required=True,
                        help="Path to phish.csv (or any labelled URL CSV)")
    parser.add_argument("--output", default="../api/core/saved_models",
                        help="Directory to write model files (default: ../api/core/saved_models)")
    args = parser.parse_args()

    if not Path(args.data).exists():
        print(f"Error: dataset not found: {args.data}")
        sys.exit(1)

    train(args.data, args.output)

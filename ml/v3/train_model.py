import csv
import json
import math
import platform

from pathlib import Path
from collections import Counter, defaultdict
from datetime import datetime, timezone
from importlib.metadata import version
from time import perf_counter

import joblib
import numpy as np
import sklearn

from sklearn.ensemble import RandomForestClassifier

from ml.v2.features import (
    FEATURE_VERSION,
    HOSTNAME_FEATURES_V2,
    build_feature_matrix
)

from evaluation.inspect_datasets_v3 import (
    analyze_url,
    sha256_file,
    load_previous_domains
)

from evaluation.prepare_dataset import (
    load_screening_domains
)

from evaluation.metrics import calculate_metrics


# ==========================================
# 1. CONFIGURATION
# ==========================================

BASE_DIR = Path(__file__).resolve().parents[2]

DATA_DIR = BASE_DIR / "datasets" / "processed"
REPORT_DIR = BASE_DIR / "reports"
MODEL_DIR = BASE_DIR / "models"

PREPARATION_FILE = (
    REPORT_DIR / "dataset_preparation_v3.json"
)

REPORT_FILE = (
    REPORT_DIR / "random_forest_v3_evaluation.json"
)

MODEL_FILE = MODEL_DIR / "rf_hostname_v3.joblib"

MODEL_NAME = "rf_hostname_v3"
MODEL_VERSION = "3.0.0"

MODEL_PARAMETERS = {
    "n_estimators": 200,
    "max_depth": 20,
    "min_samples_split": 5,
    "min_samples_leaf": 2,
    "max_features": "sqrt",
    "random_state": 42,
    "n_jobs": -1
}

EXPECTED_HASHES = {
    "train_v3.csv":
        "4267472bf3eb9e77ffa74a9d40f830ea658"
        "efe798641eb87512b504e2df9b510",

    "validation_v3.csv":
        "2324f77e36ffb65e919d7aa22937b5f6e"
        "e0253df33ad66622d4935ea70e419a7",

    "test_v3.csv":
        "bb866ec9ff8cd8dd989420570030213f"
        "0de3d920df7208e5484654e4460f59eb"
}

EXPECTED_COUNTS = {
    "train": {
        "benign": 8000,
        "phishing": 7000,
        "malware": 1000
    },

    "validation": {
        "benign": 500,
        "phishing": 400,
        "malware": 100
    }
}

MINIMUM_TARGETS = {
    "accuracy": 0.90,
    "precision": 0.90,
    "recall": 0.90,
    "f1_score": 0.90,
    "specificity": 0.95,
    "false_positive_rate": 0.05,
    "false_negative_rate": 0.10
}

OFFICIAL_DOMAINS = [
    "google.com",
    "bca.co.id",
    "github.com",
    "microsoft.com",
    "apple.com",
    "wikipedia.org",
    "tokopedia.com",
    "bankmandiri.co.id",
    "bri.co.id",
    "komdigi.go.id"
]


# ==========================================
# 2. DATASET INTEGRITY
# ==========================================

def read_dataset(split):

    filename = f"{split}_v3.csv"
    path = DATA_DIR / filename

    if sha256_file(path) != EXPECTED_HASHES[filename]:
        raise RuntimeError(
            f"Dataset hash mismatch: {filename}"
        )

    with path.open(
        encoding="utf-8-sig",
        newline=""
    ) as file:

        rows = list(csv.DictReader(file))

    categories = Counter(
        row["category"] for row in rows
    )

    if dict(categories) != EXPECTED_COUNTS[split]:
        raise RuntimeError(
            f"Unexpected category distribution: {split}"
        )

    expected_labels = {
        "benign": 0,
        "phishing": 1,
        "malware": 1
    }

    for row in rows:

        row["label"] = int(row["label"])

        if row["split"] != split:
            raise RuntimeError("Invalid split.")

        if row["label"] != expected_labels[row["category"]]:
            raise RuntimeError("Category-label mismatch.")

        information = analyze_url(row["url"])

        if information is None:
            raise RuntimeError("Invalid dataset URL.")

        for field in [
            "hostname",
            "domain_group",
            "hostname_type"
        ]:

            if information[field] != row[field]:
                raise RuntimeError(
                    "Hostname metadata mismatch."
                )

    for field in [
        "sample_id",
        "url",
        "hostname",
        "domain_group"
    ]:

        if len({row[field] for row in rows}) != len(rows):
            raise RuntimeError(
                f"Duplicate {field}: {split}"
            )

    return rows


def load_datasets():

    with PREPARATION_FILE.open(
        encoding="utf-8"
    ) as file:

        preparation = json.load(file)

    if not preparation["integrity"]["integrity_passed"]:
        raise RuntimeError(
            "Dataset preparation integrity failed."
        )

    if preparation["synthetic_hostname_augmentation"]:
        raise RuntimeError(
            "Unexpected synthetic augmentation."
        )

    if preparation["original_datasets_modified"]:
        raise RuntimeError(
            "Original datasets were modified."
        )

    if preparation["output_hashes"] != EXPECTED_HASHES:
        raise RuntimeError(
            "Dataset preparation hash mismatch."
        )

    train = read_dataset("train")
    validation = read_dataset("validation")

    train_groups = {
        row["domain_group"] for row in train
    }

    validation_groups = {
        row["domain_group"] for row in validation
    }

    if train_groups & validation_groups:
        raise RuntimeError(
            "Training-validation domain leakage."
        )

    previous = load_previous_domains()

    old_evaluation = (
        previous["validation.csv"]["groups"]
        | previous["test.csv"]["groups"]
    )

    all_previous = set()

    for item in previous.values():
        all_previous.update(item["groups"])

    screening = set(load_screening_domains())

    if not screening:
        raise RuntimeError(
            "Screening domains unavailable."
        )

    fixed_exclusions = (
        screening
        | set(OFFICIAL_DOMAINS)
        | {"example.com"}
    )

    if train_groups & (
        old_evaluation | fixed_exclusions
    ):
        raise RuntimeError(
            "Excluded training domain detected."
        )

    if validation_groups & (
        all_previous | fixed_exclusions
    ):
        raise RuntimeError(
            "Validation contains previously used domains."
        )

    return train, validation


# ==========================================
# 3. MODEL SCORING
# ==========================================

def predict_scores(model, matrix):

    if list(model.classes_) != [0, 1]:
        raise RuntimeError(
            "Unexpected model classes."
        )

    scores = model.predict_proba(matrix)[:, 1]

    if not np.isfinite(scores).all():
        raise RuntimeError(
            "Non-finite prediction scores."
        )

    if np.any((scores < 0) | (scores > 1)):
        raise RuntimeError(
            "Invalid prediction scores."
        )

    return scores


def create_results(dataset, scores):

    if len(dataset) != len(scores):
        raise RuntimeError(
            "Prediction count mismatch."
        )

    return [
        {
            "sample_id": row["sample_id"],
            "label": row["label"],
            "category": row["category"],
            "hostname_type": row["hostname_type"],
            "source": row["source"],
            "source_status": row["source_status"],
            "label_quality": row["label_quality"],

            "is_indonesian": (
                row["domain_group"].endswith(".id")
            ),

            "malicious_score": float(score)
        }

        for row, score in zip(dataset, scores)
    ]


# ==========================================
# 4. SUBGROUP EVALUATION
# ==========================================

def summarize_group(rows, threshold):

    tn = fp = fn = tp = 0

    for row in rows:

        predicted = int(
            row["malicious_score"] >= threshold
        )

        actual = row["label"]

        if actual == 0:
            if predicted == 0:
                tn += 1
            else:
                fp += 1

        else:
            if predicted == 1:
                tp += 1
            else:
                fn += 1

    benign_count = tn + fp
    malicious_count = tp + fn

    return {
        "total_samples": len(rows),
        "benign_samples": benign_count,
        "malicious_samples": malicious_count,

        "confusion_matrix": {
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp
        },

        "accuracy": (
            (tn + tp) / len(rows)
            if rows else None
        ),

        "recall": (
            tp / malicious_count
            if malicious_count else None
        ),

        "false_negative_rate": (
            fn / malicious_count
            if malicious_count else None
        ),

        "specificity": (
            tn / benign_count
            if benign_count else None
        ),

        "false_positive_rate": (
            fp / benign_count
            if benign_count else None
        )
    }


def evaluate_subgroups(results, threshold):

    output = {}

    for field in [
        "category",
        "hostname_type",
        "source",
        "source_status",
        "label_quality"
    ]:

        groups = defaultdict(list)

        for row in results:
            groups[row[field]].append(row)

        output[field] = {
            name: summarize_group(rows, threshold)
            for name, rows in groups.items()
        }

    output["category_hostname"] = {}

    for category in [
        "benign",
        "phishing",
        "malware"
    ]:

        groups = defaultdict(list)

        for row in results:

            if row["category"] == category:

                groups[row["hostname_type"]].append(
                    row
                )

        output["category_hostname"][category] = {
            name: summarize_group(rows, threshold)
            for name, rows in groups.items()
        }

    output["malware_status"] = {}

    for status in ["online", "offline"]:

        rows = [
            row for row in results

            if row["category"] == "malware"
            and row["source_status"] == status
        ]

        output["malware_status"][status] = (
            summarize_group(rows, threshold)
        )

    output["geographic"] = {
        "indonesian": summarize_group(
            [
                row for row in results
                if row["is_indonesian"]
            ],
            threshold
        ),

        "non_indonesian": summarize_group(
            [
                row for row in results
                if not row["is_indonesian"]
            ],
            threshold
        )
    }

    return output


# ==========================================
# 5. TARGET CHECKING
# ==========================================

def check_minimum_targets(metrics):

    return {
        "accuracy": (
            metrics["accuracy"] >= 0.90
        ),

        "precision": (
            metrics["precision"] >= 0.90
        ),

        "recall": (
            metrics["recall"] >= 0.90
        ),

        "f1_score": (
            metrics["f1_score"] >= 0.90
        ),

        "specificity": (
            metrics["specificity"] >= 0.95
        ),

        "false_positive_rate": (
            metrics["false_positive_rate"] <= 0.05
        ),

        "false_negative_rate": (
            metrics["false_negative_rate"] <= 0.10
        )
    }


def check_critical_subgroups(results, threshold):

    subgroups = {}

    for name in [
        "www_only",
        "other_subdomain"
    ]:

        rows = [
            row for row in results
            if row["hostname_type"] == name
        ]

        subgroups[name] = summarize_group(
            rows,
            threshold
        )

    checks = {}

    for name, metrics in subgroups.items():

        fpr = metrics["false_positive_rate"]
        recall = metrics["recall"]

        checks[f"{name}_benign_fpr"] = (
            metrics["benign_samples"] >= 30
            and fpr is not None
            and fpr <= 0.10
        )

        checks[f"{name}_malicious_recall"] = (
            metrics["malicious_samples"] >= 30
            and recall is not None
            and recall >= 0.80
        )

    return checks


# ==========================================
# 6. THRESHOLD SELECTION
# ==========================================

def select_threshold(results):

    labels = np.asarray([
        row["label"] for row in results
    ])

    scores = np.asarray([
        row["malicious_score"]
        for row in results
    ])

    thresholds = sorted(
        set(scores.tolist())
        | {0.0, 0.5, 1.0}
    )

    candidates = []

    for threshold in thresholds:

        predicted = scores >= threshold

        tp = int(np.sum(
            (labels == 1) & predicted
        ))

        fp = int(np.sum(
            (labels == 0) & predicted
        ))

        tn = int(np.sum(
            (labels == 0) & ~predicted
        ))

        fn = int(np.sum(
            (labels == 1) & ~predicted
        ))

        precision = (
            tp / (tp + fp)
            if tp + fp else 0.0
        )

        recall = tp / (tp + fn)
        specificity = tn / (tn + fp)

        f1 = (
            2 * tp / (2 * tp + fp + fn)
            if 2 * tp + fp + fn else 0.0
        )

        metrics = {
            "accuracy": (
                (tp + tn) / len(labels)
            ),
            "precision": precision,
            "recall": recall,
            "f1_score": f1,
            "specificity": specificity,
            "false_positive_rate": (
                fp / (fp + tn)
            ),
            "false_negative_rate": (
                fn / (fn + tp)
            )
        }

        checks = check_minimum_targets(
            metrics
        )

        subgroup_checks = check_critical_subgroups(
            results,
            threshold
        )

        candidates.append({
            "threshold": float(threshold),
            **metrics,

            "minimum_targets_met": (
                all(checks.values())
            ),

            "critical_subgroups_met": (
                all(subgroup_checks.values())
            )
        })

    feasible = [
        row for row in candidates

        if row["minimum_targets_met"]
        and row["critical_subgroups_met"]
    ]

    conservative = [
        row for row in candidates

        if row["false_positive_rate"] <= 0.05
        and row["critical_subgroups_met"]
    ]

    best_f1 = max(
        candidates,

        key=lambda row: (
            row["f1_score"],
            row["recall"],
            -row["false_positive_rate"]
        )
    )

    if feasible:

        selected = max(
            feasible,

            key=lambda row: (
                row["f1_score"],
                row["recall"]
            )
        )

        status = "validation_targets_met"

    elif conservative:

        selected = max(
            conservative,

            key=lambda row: (
                row["recall"],
                row["f1_score"]
            )
        )

        status = "diagnostic_conservative"

    else:

        selected = best_f1
        status = "diagnostic_best_f1"

    return {
        "evaluated_thresholds": len(thresholds),

        "feasible_thresholds": len(feasible),

        "selected_threshold": (
            selected["threshold"]
        ),

        "selection_status": status,

        "selection_targets_met": bool(feasible),

        "selected_candidate": selected,

        "best_f1_candidate": best_f1
    }


# ==========================================
# 7. OFFICIAL DOMAIN REGRESSION TEST
# ==========================================

def official_domain_test(model, threshold):

    urls = [
        f"https://{prefix}{domain}"

        for domain in OFFICIAL_DOMAINS

        for prefix in ["", "www."]
    ]

    matrix = build_feature_matrix(urls)

    scores = predict_scores(model, matrix)

    results = []

    for url, score in zip(urls, scores):

        results.append({
            "url": url,

            "malicious_score": float(score),

            "risk_signal": (
                "elevated"
                if score >= threshold
                else "low"
            )
        })

    return {
        "total_urls": len(results),

        "low_risk_count": sum(
            row["risk_signal"] == "low"
            for row in results
        ),

        "www_low_risk_count": sum(
            row["risk_signal"] == "low"
            and row["url"].startswith("https://www.")
            for row in results
        ),

        "used_for_threshold_selection": False,

        "verified_live_safety": False,

        "results": results
    }


# ==========================================
# 8. INFERENCE LATENCY
# ==========================================

def measure_latency(model, dataset):

    model.set_params(n_jobs=1)

    for _ in range(3):

        predict_scores(
            model,
            build_feature_matrix([
                "https://example.com"
            ])
        )

    times = []

    for row in dataset:

        start = perf_counter()

        matrix = build_feature_matrix([
            row["url"]
        ])

        predict_scores(model, matrix)

        elapsed = (
            perf_counter() - start
        ) * 1000

        times.append(elapsed)

    return {
        "total_samples": len(times),
        "average_ms": float(np.mean(times)),
        "median_ms": float(np.median(times)),
        "p95_ms": float(np.percentile(times, 95)),
        "minimum_ms": float(np.min(times)),
        "maximum_ms": float(np.max(times))
    }


# ==========================================
# 9. MODEL EXPORT
# ==========================================

def save_model(
    model,
    threshold,
    selection_status
):

    artifact = {
        "model": model,
        "model_name": MODEL_NAME,
        "model_version": MODEL_VERSION,

        "feature_version": FEATURE_VERSION,

        "feature_names": list(
            HOSTNAME_FEATURES_V2
        ),

        "class_mapping": {
            0: "benign",
            1: "malicious"
        },

        "diagnostic_threshold": threshold,

        "production_threshold": None,

        "selection_status": selection_status,

        "approved_for_production": False,

        "role": "supporting_risk_signal",

        "shadow_mode": True,

        "sklearn_version": sklearn.__version__,
        "numpy_version": np.__version__,

        "joblib_version": version("joblib"),

        "tldextract_version": version(
            "tldextract"
        ),

        "dataset_hashes": {
            name: EXPECTED_HASHES[name]

            for name in [
                "train_v3.csv",
                "validation_v3.csv"
            ]
        },

        "reserved_test_hash": (
            EXPECTED_HASHES["test_v3.csv"]
        )
    }

    temporary = MODEL_FILE.with_suffix(".tmp")

    joblib.dump(
        artifact,
        temporary,
        compress=3
    )

    temporary.replace(MODEL_FILE)

    return {
        "filename": MODEL_FILE.name,

        "sha256": sha256_file(MODEL_FILE),

        "size_bytes": MODEL_FILE.stat().st_size
    }


def save_report(report):

    temporary = REPORT_FILE.with_suffix(".tmp")

    with temporary.open(
        "w",
        encoding="utf-8"
    ) as file:

        json.dump(
            report,
            file,
            indent=4,
            ensure_ascii=False,
            allow_nan=False
        )

    temporary.replace(REPORT_FILE)


# ==========================================
# 10. MAIN TRAINING PIPELINE
# ==========================================

def main():

    print(
        "\n========== SECURA RANDOM FOREST V3 =========="
    )

    MODEL_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    if MODEL_FILE.exists() or REPORT_FILE.exists():

        raise FileExistsError(
            "V3 model or report already exists."
        )

    train, validation = load_datasets()

    print("Dataset integrity: PASSED")

    print("Training samples:", len(train))

    print("Validation samples:", len(validation))

    print("Held-out test used: NO")

    print("\nExtracting features...")

    start = perf_counter()

    x_train = build_feature_matrix([
        row["url"] for row in train
    ])

    y_train = np.asarray([
        row["label"] for row in train
    ])

    x_validation = build_feature_matrix([
        row["url"] for row in validation
    ])

    extraction_seconds = (
        perf_counter() - start
    )

    print("Training matrix:", x_train.shape)

    print(
        "Validation matrix:",
        x_validation.shape
    )

    if x_train.shape != (16000, 17):
        raise RuntimeError(
            "Unexpected training matrix."
        )

    if x_validation.shape != (1000, 17):
        raise RuntimeError(
            "Unexpected validation matrix."
        )

    print("\nTraining Random Forest V3...")

    model = RandomForestClassifier(
        **MODEL_PARAMETERS
    )

    start = perf_counter()

    model.fit(x_train, y_train)

    training_seconds = (
        perf_counter() - start
    )

    print(
        "Training completed:",
        round(training_seconds, 3),
        "seconds"
    )

    training_scores = predict_scores(
        model,
        x_train
    )

    validation_scores = predict_scores(
        model,
        x_validation
    )

    results = create_results(
        validation,
        validation_scores
    )

    print("\nSelecting validation threshold...")

    threshold_analysis = select_threshold(
        results
    )

    threshold = threshold_analysis[
        "selected_threshold"
    ]

    labels = [
        row["label"] for row in validation
    ]

    training_metrics = calculate_metrics(
        y_train,
        training_scores,
        threshold
    )

    default_metrics = calculate_metrics(
        labels,
        validation_scores,
        0.5
    )

    selected_metrics = calculate_metrics(
        labels,
        validation_scores,
        threshold
    )

    subgroups = evaluate_subgroups(
        results,
        threshold
    )

    minimum_checks = check_minimum_targets(
        selected_metrics
    )

    subgroup_checks = check_critical_subgroups(
        results,
        threshold
    )

    print("\nRunning official domain test...")

    smoke_test = official_domain_test(
        model,
        threshold
    )

    print("\nMeasuring inference latency...")

    latency = measure_latency(
        model,
        validation
    )

    feature_importance = sorted(
        [
            {
                "feature": name,
                "importance": float(importance)
            }

            for name, importance in zip(
                HOSTNAME_FEATURES_V2,
                model.feature_importances_
            )
        ],

        key=lambda row: row["importance"],

        reverse=True
    )

    for filename in [
        "train_v3.csv",
        "validation_v3.csv"
    ]:

        if sha256_file(
            DATA_DIR / filename
        ) != EXPECTED_HASHES[filename]:

            raise RuntimeError(
                f"Dataset changed: {filename}"
            )

    artifact = save_model(
        model,
        threshold,
        threshold_analysis["selection_status"]
    )

    report = {
        "evaluation_time": datetime.now(
            timezone.utc
        ).isoformat(),

        "model": MODEL_NAME,
        "model_version": MODEL_VERSION,

        "feature_version": FEATURE_VERSION,

        "feature_count": len(
            HOSTNAME_FEATURES_V2
        ),

        "feature_names": list(
            HOSTNAME_FEATURES_V2
        ),

        "model_parameters": MODEL_PARAMETERS,

        "training_samples": len(train),

        "validation_samples": len(validation),

        "dataset_hashes": EXPECTED_HASHES,

        "environment": {
            "python": platform.python_version(),

            "scikit_learn": sklearn.__version__,

            "numpy": np.__version__,

            "joblib": version("joblib"),

            "tldextract": version("tldextract")
        },

        "feature_extraction_seconds": (
            extraction_seconds
        ),

        "training_seconds": training_seconds,

        "training_metrics": training_metrics,

        "validation_default_threshold": (
            default_metrics
        ),

        "validation_selected_threshold": (
            selected_metrics
        ),

        "threshold_analysis": threshold_analysis,

        "subgroup_evaluation": subgroups,

        "minimum_targets": MINIMUM_TARGETS,

        "minimum_target_checks": minimum_checks,

        "critical_subgroup_checks": subgroup_checks,

        "official_domain_smoke_test": smoke_test,

        "feature_importance": feature_importance,

        "latency": latency,

        "artifact": artifact,

        "held_out_test_used": False,

        "old_final_test_predictions_performed": False,

        "approved_for_production": False,

        "shadow_mode": True,

        "limitations": [
            "Benign labels remain unverified candidates.",
            "URLhaus malware labels are predominantly historical.",
            "Online malware validation sample count is insufficient.",
            "Indonesian domain representation is insufficient.",
            "No benign IP-address samples are available.",
            "Evaluation is domain-disjoint, not temporally independent.",
            "Model scores are not calibrated probabilities.",
            "Hostname-only features cannot detect path-specific threats.",
            "Commercial-use permissions require manual review."
        ],

        "validation_results": results
    }

    save_report(report)

    print(
        "\n========== VALIDATION RESULTS =========="
    )

    for name in [
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "specificity",
        "false_positive_rate",
        "false_negative_rate",
        "roc_auc"
    ]:

        print(
            f"{name:<24}: "
            f"{selected_metrics[name]:.4f}"
        )

    print("\nSelected threshold:", threshold)

    print(
        "Selection status:",
        threshold_analysis["selection_status"]
    )

    print(
        "Feasible thresholds:",
        threshold_analysis["feasible_thresholds"]
    )

    print(
        "\n========== CRITICAL SUBGROUPS =========="
    )

    for name in [
        "www_only",
        "other_subdomain",
        "www_with_other_subdomain",
        "root_domain",
        "ip_address"
    ]:

        metrics = subgroups[
            "hostname_type"
        ].get(name)

        if metrics is not None:

            print("\nHostname type:", name)

            print(
                "Benign FPR:",
                metrics["false_positive_rate"]
            )

            print(
                "Malicious recall:",
                metrics["recall"]
            )

    print(
        "\n========== OFFICIAL DOMAIN TEST =========="
    )

    for row in smoke_test["results"]:

        print(
            row["url"],
            "|",
            round(row["malicious_score"], 4),
            "|",
            row["risk_signal"]
        )

    print(
        "\nAverage latency:",
        round(latency["average_ms"], 3),
        "ms"
    )

    print("Model saved:", MODEL_FILE)

    print("Report saved:", REPORT_FILE)

    print("Held-out test used: NO")

    print("Shadow mode: ENABLED")

    print("Production approval: NOT GRANTED")

    print(
        "========== V3 TRAINING COMPLETED =========="
    )


if __name__ == "__main__":
    main()
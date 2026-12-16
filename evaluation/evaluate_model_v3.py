import csv
import json

from pathlib import Path
from collections import Counter
from datetime import datetime, timezone
from importlib.metadata import version
from time import perf_counter

import joblib
import numpy as np

from sklearn.ensemble import RandomForestClassifier

from ml.features import (
    HOSTNAME_FEATURES,
    build_feature_matrix as build_features_v1
)

from ml.v2.features import (
    HOSTNAME_FEATURES_V2,
    build_feature_matrix as build_features_v2
)

from ml.v3.train_model import (
    load_datasets,
    create_results,
    evaluate_subgroups,
    check_minimum_targets,
    check_critical_subgroups,
    official_domain_test,
    predict_scores,
    OFFICIAL_DOMAINS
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

BASE_DIR = Path(__file__).resolve().parents[1]

MODEL_DIR = BASE_DIR / "models"
DATA_DIR = BASE_DIR / "datasets" / "processed"
REPORT_DIR = BASE_DIR / "reports"

TEST_FILE = DATA_DIR / "test_v3.csv"

REPORT_FILE = (
    REPORT_DIR / "final_model_comparison.json"
)

EXPECTED_TEST_HASH = (
    "bb866ec9ff8cd8dd989420570030213f"
    "0de3d920df7208e5484654e4460f59eb"
)

EXPECTED_CATEGORIES = {
    "benign": 1000,
    "phishing": 800,
    "malware": 200
}

MODEL_CONFIGS = {
    "v1": {
        "filename": "rf_hostname.joblib",
        "model_name": "rf_hostname",
        "feature_version": "1.0.0",
        "feature_names": HOSTNAME_FEATURES,
        "feature_count": 15,
        "threshold": 0.39708263052356607,
        "sha256": (
            "6b545ebb0c00307052b1e6c8004900d99"
            "e4dfa33c54734a1abca1d7fee2f71cd"
        )
    },

    "v2": {
        "filename": "rf_hostname_v2.joblib",
        "model_name": "rf_hostname_v2",
        "feature_version": "2.0.0",
        "feature_names": HOSTNAME_FEATURES_V2,
        "feature_count": 17,
        "threshold": 0.45464702028929693,
        "sha256": (
            "ed1ec8243c0aa77fadc71e99426f9d288"
            "1d05bcc056a34a97ec8d44ce9ce76dd"
        )
    },

    "v3": {
        "filename": "rf_hostname_v3.joblib",
        "model_name": "rf_hostname_v3",
        "feature_version": "2.0.0",
        "feature_names": HOSTNAME_FEATURES_V2,
        "feature_count": 17,
        "threshold": 0.4988011209924028,
        "sha256": (
            "e3081b23f30a86fb696e146d8d8b1920f"
            "42b5423946d4fa065af202e61b68e59"
        )
    }
}


# ==========================================
# 2. TEST DATASET VERIFICATION
# ==========================================

def load_test_dataset():

    if not TEST_FILE.is_file():
        raise FileNotFoundError(TEST_FILE)

    if sha256_file(TEST_FILE) != EXPECTED_TEST_HASH:
        raise RuntimeError(
            "Test dataset hash mismatch."
        )

    with TEST_FILE.open(
        encoding="utf-8-sig",
        newline=""
    ) as file:

        rows = list(csv.DictReader(file))

    if len(rows) != 2000:
        raise RuntimeError(
            "Unexpected test dataset size."
        )

    categories = Counter(
        row["category"] for row in rows
    )

    if dict(categories) != EXPECTED_CATEGORIES:
        raise RuntimeError(
            "Unexpected test category distribution."
        )

    for row in rows:

        row["label"] = int(row["label"])

        if row["split"] != "test":
            raise RuntimeError(
                "Invalid dataset split."
            )

        expected_label = (
            0 if row["category"] == "benign"
            else 1
        )

        if row["label"] != expected_label:
            raise RuntimeError(
                "Category-label mismatch."
            )

        information = analyze_url(row["url"])

        if information is None:
            raise RuntimeError(
                "Invalid test URL."
            )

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

        unique_values = {
            row[field] for row in rows
        }

        if len(unique_values) != len(rows):
            raise RuntimeError(
                f"Duplicate {field} detected."
            )

    return rows


def verify_domain_independence(test):

    test_groups = {
        row["domain_group"]
        for row in test
    }

    previous = load_previous_domains()

    previous_overlaps = {}

    for filename, information in previous.items():

        overlap = (
            test_groups
            & information["groups"]
        )

        previous_overlaps[filename] = len(overlap)

        if overlap:
            raise RuntimeError(
                f"Domain leakage with {filename}."
            )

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

    if test_groups & fixed_exclusions:
        raise RuntimeError(
            "Previously screened domain detected."
        )

    train, validation = load_datasets()

    train_groups = {
        row["domain_group"]
        for row in train
    }

    validation_groups = {
        row["domain_group"]
        for row in validation
    }

    train_overlap = len(
        test_groups & train_groups
    )

    validation_overlap = len(
        test_groups & validation_groups
    )

    if train_overlap or validation_overlap:
        raise RuntimeError(
            "V3 domain leakage detected."
        )

    return {
        "previous_dataset_overlaps": (
            previous_overlaps
        ),
        "train_v3_overlap": train_overlap,
        "validation_v3_overlap": (
            validation_overlap
        ),
        "screening_domain_overlap": 0,
        "integrity_passed": True
    }


# ==========================================
# 3. MODEL ARTIFACT VERIFICATION
# ==========================================

def load_model(config):

    path = MODEL_DIR / config["filename"]

    if not path.is_file():
        raise FileNotFoundError(path)

    actual_hash = sha256_file(path)

    if actual_hash != config["sha256"]:
        raise RuntimeError(
            f"Model hash mismatch: {path.name}"
        )

    # Only load trusted local artifacts.
    artifact = joblib.load(path)

    if artifact["model_name"] != config["model_name"]:
        raise RuntimeError(
            "Unexpected model name."
        )

    if artifact["feature_version"] != config["feature_version"]:
        raise RuntimeError(
            "Feature version mismatch."
        )

    if tuple(artifact["feature_names"]) != tuple(
        config["feature_names"]
    ):
        raise RuntimeError(
            "Feature order mismatch."
        )

    if artifact["diagnostic_threshold"] != config["threshold"]:
        raise RuntimeError(
            "Frozen threshold mismatch."
        )

    dependencies = {
        "sklearn_version": "scikit-learn",
        "numpy_version": "numpy",
        "tldextract_version": "tldextract",
        "joblib_version": "joblib"
    }

    for artifact_key, package in dependencies.items():

        if artifact_key not in artifact:
            continue

        if artifact[artifact_key] != version(package):
            raise RuntimeError(
                f"Dependency version mismatch: {package}"
            )

    model = artifact["model"]

    if not isinstance(model, RandomForestClassifier):
        raise RuntimeError(
            "Unexpected model algorithm."
        )

    if list(model.classes_) != [0, 1]:
        raise RuntimeError(
            "Unexpected model classes."
        )

    if model.n_features_in_ != config["feature_count"]:
        raise RuntimeError(
            "Unexpected model feature count."
        )

    if artifact.get("approved_for_production") is not False:
        raise RuntimeError(
            "Unexpected production approval status."
        )

    model.set_params(n_jobs=1)

    return model, {
        "filename": path.name,
        "sha256": actual_hash,
        "size_bytes": path.stat().st_size
    }


# ==========================================
# 4. FEATURE EXTRACTION
# ==========================================

def build_matrix(urls, config):

    if config["feature_count"] == 15:

        matrix = build_features_v1(
            urls,
            HOSTNAME_FEATURES
        )

    else:

        matrix = build_features_v2(urls)

    expected_shape = (
        len(urls),
        config["feature_count"]
    )

    if matrix.shape != expected_shape:
        raise RuntimeError(
            "Unexpected feature matrix shape."
        )

    if not np.isfinite(matrix).all():
        raise RuntimeError(
            "Invalid numerical features."
        )

    return matrix


# ==========================================
# 5. INFERENCE LATENCY
# ==========================================

def measure_latency(model, config, test):

    # Warm-up inference.
    for _ in range(3):

        matrix = build_matrix(
            ["https://example.com"],
            config
        )

        predict_scores(model, matrix)

    times = []

    for row in test:

        start = perf_counter()

        matrix = build_matrix(
            [row["url"]],
            config
        )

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
# 6. OFFICIAL DOMAIN REGRESSION
# ==========================================

def evaluate_official_domains(model, config):

    # The V3 helper uses the 17-feature extractor.
    if config["feature_count"] == 17:

        return official_domain_test(
            model,
            config["threshold"]
        )

    urls = [
        f"https://{prefix}{domain}"

        for domain in OFFICIAL_DOMAINS

        for prefix in ["", "www."]
    ]

    matrix = build_matrix(urls, config)

    scores = predict_scores(
        model,
        matrix
    )

    results = []

    for url, score in zip(urls, scores):

        results.append({
            "url": url,
            "malicious_score": float(score),
            "risk_signal": (
                "elevated"
                if score >= config["threshold"]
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
# 7. MODEL EVALUATION
# ==========================================

def evaluate_model(
    model_version,
    config,
    test,
    matrix,
    model,
    artifact
):

    print(
        f"\nEvaluating Random Forest {model_version.upper()}"
    )

    threshold = config["threshold"]

    scores = predict_scores(
        model,
        matrix
    )

    labels = [
        row["label"]
        for row in test
    ]

    metrics = calculate_metrics(
        labels,
        scores,
        threshold
    )

    results = create_results(
        test,
        scores
    )

    subgroups = evaluate_subgroups(
        results,
        threshold
    )

    minimum_checks = check_minimum_targets(
        metrics
    )

    critical_checks = check_critical_subgroups(
        results,
        threshold
    )

    smoke_test = evaluate_official_domains(
        model,
        config
    )

    latency = measure_latency(
        model,
        config,
        test
    )

    return {
        "model_version": model_version,
        "feature_count": config["feature_count"],
        "threshold": threshold,
        "test_samples": len(test),

        "metrics": metrics,

        "subgroup_evaluation": subgroups,

        "minimum_target_checks": minimum_checks,

        "critical_subgroup_checks": critical_checks,

        "minimum_targets_passed": all(
            minimum_checks.values()
        ),

        "critical_subgroups_passed": all(
            critical_checks.values()
        ),

        "official_domain_smoke_test": smoke_test,

        "latency": latency,

        "artifact": artifact,

        "approved_for_production": False,

        "shadow_mode": True
    }


# ==========================================
# 8. TERMINAL SUMMARY
# ==========================================

def print_comparison(results):

    print(
        "\n========== FINAL MODEL COMPARISON =========="
    )

    print(
        f"{'Metric':<28}"
        f"{'V1':>12}"
        f"{'V2':>12}"
        f"{'V3':>12}"
    )

    print("-" * 64)

    metrics = [
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "specificity",
        "false_positive_rate",
        "false_negative_rate",
        "roc_auc"
    ]

    for name in metrics:

        values = [
            results[key]["metrics"][name]

            for key in ["v1", "v2", "v3"]
        ]

        print(
            f"{name:<28}"
            + "".join(
                f"{value:>11.2%}"
                for value in values
            )
        )

    print("\n========== WWW SUBGROUP ==========")

    for name, result in results.items():

        www = result[
            "subgroup_evaluation"
        ]["hostname_type"]["www_only"]

        print("\nModel:", name.upper())

        print(
            "Benign WWW FPR:",
            www["false_positive_rate"]
        )

        print(
            "Malicious WWW recall:",
            www["recall"]
        )

        print(
            "Official domain test:",
            result["official_domain_smoke_test"][
                "low_risk_count"
            ],
            "/ 20"
        )

        print(
            "Average latency:",
            round(
                result["latency"]["average_ms"],
                3
            ),
            "ms"
        )

        print(
            "Minimum targets passed:",
            result["minimum_targets_passed"]
        )

        print(
            "Critical subgroups passed:",
            result["critical_subgroups_passed"]
        )


# ==========================================
# 9. MAIN EVALUATION PIPELINE
# ==========================================

def main():

    print(
        "\n========== SECURA FINAL EVALUATION =========="
    )

    if REPORT_FILE.exists():
        raise FileExistsError(
            "Final evaluation report already exists."
        )

    REPORT_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    print("\nVerifying test dataset...")

    test = load_test_dataset()

    independence = verify_domain_independence(
        test
    )

    print("Test samples:", len(test))

    print("Dataset integrity: PASSED")

    print("Domain independence: PASSED")

    print("\nVerifying all model artifacts...")

    loaded_models = {
        name: load_model(config)

        for name, config in MODEL_CONFIGS.items()
    }

    urls = [
        row["url"] for row in test
    ]

    print("\nExtracting numerical features...")

    matrices = {
        15: build_matrix(
            urls,
            MODEL_CONFIGS["v1"]
        ),

        17: build_matrix(
            urls,
            MODEL_CONFIGS["v2"]
        )
    }

    results = {}

    for name, config in MODEL_CONFIGS.items():

        model, artifact = loaded_models[name]

        results[name] = evaluate_model(
            model_version=name,
            config=config,
            test=test,
            matrix=matrices[config["feature_count"]],
            model=model,
            artifact=artifact
        )

    # Verify that source artifacts were not modified.
    if sha256_file(TEST_FILE) != EXPECTED_TEST_HASH:

        raise RuntimeError(
            "Test dataset changed during evaluation."
        )

    for config in MODEL_CONFIGS.values():

        path = MODEL_DIR / config["filename"]

        if sha256_file(path) != config["sha256"]:

            raise RuntimeError(
                "Model artifact changed."
            )

    report = {
        "evaluation_time": datetime.now(
            timezone.utc
        ).isoformat(),

        "evaluation_type": (
            "final_domain_disjoint_model_comparison"
        ),

        "test_dataset": TEST_FILE.name,

        "test_dataset_sha256": EXPECTED_TEST_HASH,

        "test_samples": len(test),

        "test_categories": EXPECTED_CATEGORIES,

        "domain_independence": independence,

        "models": results,

        "training_performed": False,

        "threshold_optimization_performed": False,

        "model_artifacts_modified": False,

        "test_dataset_modified": False,

        "target_websites_visited": False,

        "production_approved_models": [],

        "shadow_mode_required": True,

        "limitations": [
            "All models use frozen diagnostic thresholds.",
            "Benign labels are unverified candidates.",
            "Malware samples are predominantly historical.",
            "Indonesian domain representation is insufficient.",
            "Benign IP-address samples are unavailable.",
            "Domain-disjoint evaluation is not temporally independent.",
            "Model scores are not calibrated probabilities.",
            "Hostname-only classification cannot detect path-specific threats.",
            "Test comparisons are descriptive and must not be used for threshold tuning.",
            "Selecting a model using this test requires another independent test for unbiased evaluation of the selected model.",
            "Commercial-use permissions require manual review."
        ]
    }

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

    print_comparison(results)

    print("\nReport saved:", REPORT_FILE)

    print("Model training performed: NO")

    print("Threshold optimization: NO")

    print("Model artifacts modified: NO")

    print("Production approval: NOT GRANTED")

    print("Shadow mode: REQUIRED")

    print(
        "========== FINAL EVALUATION COMPLETED =========="
    )


if __name__ == "__main__":
    main()
import numpy as np

from sklearn.metrics import (
    confusion_matrix,
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    balanced_accuracy_score,
    roc_auc_score,
    average_precision_score
)


def safe_divide(numerator, denominator):

    if denominator == 0:
        return None

    return float(numerator / denominator)


# ==========================================
# 1. BINARY CLASSIFICATION METRICS
# ==========================================

def calculate_metrics(
    y_true,
    malicious_scores,
    threshold=0.5
):

    y_true = np.asarray(
        y_true,
        dtype=int
    )

    scores = np.asarray(
        malicious_scores,
        dtype=float
    )

    if len(y_true) == 0:

        raise ValueError(
            "Evaluation dataset is empty."
        )

    if len(y_true) != len(scores):

        raise ValueError(
            "Label and score counts do not match."
        )

    if not np.isin(y_true, [0, 1]).all():

        raise ValueError(
            "Invalid ground truth labels."
        )

    if not np.isfinite(scores).all():

        raise ValueError(
            "Non-finite prediction scores."
        )

    if not ((scores >= 0) & (scores <= 1)).all():

        raise ValueError(
            "Prediction scores out of range."
        )

    if not 0 <= threshold <= 1:

        raise ValueError(
            "Invalid classification threshold."
        )

    y_pred = (
        scores >= threshold
    ).astype(int)

    matrix = confusion_matrix(
        y_true,
        y_pred,
        labels=[0, 1]
    )

    tn, fp, fn, tp = [
        int(value)
        for value in matrix.ravel()
    ]

    specificity = safe_divide(
        tn, tn + fp
    )

    fpr = safe_divide(
        fp, fp + tn
    )

    fnr = safe_divide(
        fn, fn + tp
    )

    has_both_classes = (
        len(np.unique(y_true)) == 2
    )

    return {
        "threshold": float(threshold),

        "total_samples": int(
            len(y_true)
        ),

        "confusion_matrix": {
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp
        },

        "accuracy": float(
            accuracy_score(
                y_true,
                y_pred
            )
        ),

        "precision": float(
            precision_score(
                y_true,
                y_pred,
                zero_division=0
            )
        ),

        "recall": safe_divide(
            tp, tp + fn
        ),

        "f1_score": float(
            f1_score(
                y_true,
                y_pred,
                zero_division=0
            )
        ),

        "specificity": specificity,

        "false_positive_rate": fpr,

        "false_negative_rate": fnr,

        "balanced_accuracy": (
            float(
                balanced_accuracy_score(
                    y_true,
                    y_pred
                )
            )
            if has_both_classes
            else None
        ),

        "roc_auc": (
            float(
                roc_auc_score(
                    y_true,
                    scores
                )
            )
            if has_both_classes
            else None
        ),

        "average_precision": (
            float(
                average_precision_score(
                    y_true,
                    scores
                )
            )
            if has_both_classes
            else None
        )
    }


# ==========================================
# 2. CATEGORY-LEVEL EVALUATION
# ==========================================

def calculate_category_metrics(
    results,
    threshold=0.5
):

    categories = sorted({
        item["category"]
        for item in results
    })

    report = {}

    for category in categories:

        samples = [
            item
            for item in results
            if item["category"] == category
        ]

        metrics = calculate_metrics(
            [
                item["label"]
                for item in samples
            ],
            [
                item["malicious_score"]
                for item in samples
            ],
            threshold
        )

        report[category] = {
            "total_samples": len(samples),

            "correct_predictions": (
                metrics["confusion_matrix"]["tp"]
                + metrics["confusion_matrix"]["tn"]
            ),

            "incorrect_predictions": (
                metrics["confusion_matrix"]["fp"]
                + metrics["confusion_matrix"]["fn"]
            ),

            "correct_prediction_rate": (
                metrics["accuracy"]
            ),

            "recall": metrics["recall"],

            "specificity": (
                metrics["specificity"]
            ),

            "false_positive_rate": (
                metrics["false_positive_rate"]
            ),

            "false_negative_rate": (
                metrics["false_negative_rate"]
            )
        }

    return report


# ==========================================
# 3. INFERENCE PERFORMANCE
# ==========================================

def calculate_latency(results):

    times = np.asarray(
        [
            item["inference_time_ms"]
            for item in results
        ],
        dtype=float
    )

    if len(times) == 0:

        raise ValueError(
            "No latency measurements."
        )

    return {
        "average_ms": round(
            float(np.mean(times)), 3
        ),

        "median_ms": round(
            float(np.median(times)), 3
        ),

        "p95_ms": round(
            float(np.percentile(times, 95)), 3
        ),

        "minimum_ms": round(
            float(np.min(times)), 3
        ),

        "maximum_ms": round(
            float(np.max(times)), 3
        )
    }
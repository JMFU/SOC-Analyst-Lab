"""Metrics for independently adjudicated SOC labels; no model-generated labels."""
from collections import defaultdict


def classification_metrics(gold, predicted, labels=None):
    if len(gold) != len(predicted):
        raise ValueError("gold and predicted must have equal length")
    if not gold:
        raise ValueError("at least one labeled case is required")
    labels = sorted(set(labels or []) | set(gold) | set(predicted))
    matrix = {actual: {guess: 0 for guess in labels} for actual in labels}
    for actual, guess in zip(gold, predicted):
        if actual not in matrix or guess not in matrix[actual]:
            raise ValueError("unknown label")
        matrix[actual][guess] += 1

    per_class = {}
    for label in labels:
        tp = matrix[label][label]
        fp = sum(matrix[actual][label] for actual in labels if actual != label)
        fn = sum(matrix[label][guess] for guess in labels if guess != label)
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / (tp + fn) if tp + fn else 0.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        support = sum(matrix[label].values())
        per_class[label] = {
            "precision": precision, "recall": recall, "f1": f1, "support": support
        }
    correct = sum(matrix[label][label] for label in labels)
    return {
        "n": len(gold),
        "accuracy": correct / len(gold),
        "labels": labels,
        "confusion_matrix": matrix,
        "per_class": per_class,
        "macro_f1": sum(x["f1"] for x in per_class.values()) / len(labels),
    }


def validate_adjudication_metadata(metadata):
    """Require independent labels before allowing an 'independent' benchmark claim."""
    if not isinstance(metadata, dict):
        raise ValueError("metadata must be an object")
    if metadata.get("ground_truth_source") not in {"analyst_adjudicated", "authorized_external"}:
        raise ValueError("ground truth is not independently sourced")
    reviewers = metadata.get("reviewers")
    if (
        not isinstance(reviewers, list)
        or any(not isinstance(reviewer, str) or not reviewer.strip() for reviewer in reviewers)
        or len({reviewer.strip() for reviewer in reviewers}) < 2
    ):
        raise ValueError("at least two distinct reviewers are required")
    if metadata.get("disagreements_resolved") is not True:
        raise ValueError("adjudication disagreements must be resolved")
    if metadata.get("split") != "test":
        raise ValueError("metrics must be calculated on the reserved test split")
    return True

"""Calculate classification metrics from separately adjudicated JSON files.

Gold JSON:
{
  "metadata": {
    "ground_truth_source": "analyst_adjudicated",
    "reviewers": ["analyst-a", "analyst-b"],
    "disagreements_resolved": true,
    "split": "test"
  },
  "cases": [{"case_id": "X-1", "label": "benign"}]
}
Predictions JSON:
{"cases": [{"case_id": "X-1", "label": "benign"}]}
"""
import argparse
import json
from pathlib import Path
from collections.abc import Mapping

from evals.metrics import classification_metrics, validate_adjudication_metadata


def _case_labels(document, name):
    if not isinstance(document, Mapping):
        raise ValueError(f"{name} must be a JSON object")
    cases = document.get("cases")
    if not isinstance(cases, list) or not cases:
        raise ValueError(f"{name}.cases must be a non-empty list")
    result = {}
    for index, case in enumerate(cases):
        if not isinstance(case, Mapping):
            raise ValueError(f"{name}.cases[{index}] must be an object")
        case_id, label = case.get("case_id"), case.get("label")
        if not isinstance(case_id, str) or not case_id.strip():
            raise ValueError(f"{name}.cases[{index}].case_id must be a non-empty string")
        if not isinstance(label, str) or not label.strip():
            raise ValueError(f"{name}.cases[{index}].label must be a non-empty string")
        case_id, label = case_id.strip(), label.strip()
        if case_id in result:
            raise ValueError(f"{name} contains duplicate case_id: {case_id}")
        result[case_id] = label
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--gold", required=True)
    parser.add_argument("--predictions", required=True)
    parser.add_argument("--output", default="evals/results/independent_metrics.json")
    args = parser.parse_args()

    gold_doc = json.loads(Path(args.gold).read_text(encoding="utf-8"))
    pred_doc = json.loads(Path(args.predictions).read_text(encoding="utf-8"))
    if not isinstance(gold_doc, Mapping) or not isinstance(pred_doc, Mapping):
        raise ValueError("gold and predictions documents must be JSON objects")
    validate_adjudication_metadata(gold_doc.get("metadata"))
    gold_cases = _case_labels(gold_doc, "gold")
    pred_cases = _case_labels(pred_doc, "predictions")
    if set(gold_cases) != set(pred_cases):
        raise ValueError("gold and prediction case_id sets differ")
    ids = sorted(gold_cases)
    result = {
        "benchmark_type": "independently_adjudicated_test",
        "metadata": gold_doc["metadata"],
        "case_count": len(ids),
        "metrics": classification_metrics(
            [gold_cases[i] for i in ids], [pred_cases[i] for i in ids]
        ),
    }
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()

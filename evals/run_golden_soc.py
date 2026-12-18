"""Run the synthetic SOC golden regression suite."""
import json
from evals.golden_soc import evaluate_golden_cases

if __name__ == "__main__":
    result = evaluate_golden_cases()
    print(json.dumps(result, indent=2, ensure_ascii=False))
    raise SystemExit(0 if result["passed"] else 1)

"""Offline tests for the statistics, against values that can be checked by hand or in a textbook.

    docker compose exec api python -m app.stats_test
"""
import sys

from app import stats

passed = failed = 0


def check(description: str, condition: bool) -> None:
    global passed, failed
    if condition:
        passed += 1
        print(f"PASS  {description}")
    else:
        failed += 1
        print(f"FAIL  {description}")


def close(a, b, tolerance=1e-4) -> bool:
    return a is not None and b is not None and abs(a - b) <= tolerance


def main() -> int:
    print("--- confusion")
    c = stats.confusion([True, True, True, False, False, False, False, False], [True, True, False, True, False, False, False, False])
    check("Counts: 2 true positives, 1 false positive, 4 true negatives, 1 false negative", (c["tp"], c["fp"], c["tn"], c["fn"]) == (2, 1, 4, 1))
    check("Recall 2/3, precision 2/3, false positive rate 1/5, false negative rate 1/3",
          close(c["recall"], 0.6667) and close(c["precision"], 0.6667) and close(c["false_positive_rate"], 0.2) and close(c["false_negative_rate"], 0.3333))
    check("F1 is 2/3 and accuracy 6/8", close(c["f1"], 0.6667) and close(c["accuracy"], 0.75))
    none = stats.confusion([False, False], [False, False])
    check("With no phishing, recall is None and not an error", none["recall"] is None and none["false_negative_rate"] is None and none["false_positive_rate"] == 0.0)
    check("Detecting nothing gives F1 0, not a crash", stats.confusion([True, False], [False, False])["f1"] == 0.0)

    print("--- Wilson interval")
    check("5 out of 10 gives 0.2366 to 0.7634 (textbook value)", stats.wilson(5, 10) == [0.2366, 0.7634])
    check("0 out of 10 gives 0 to 0.2775 (textbook value): zero errors is not zero risk", stats.wilson(0, 10) == [0.0, 0.2775])
    check("10 out of 10 gives 0.7225 to 1", stats.wilson(10, 10) == [0.7225, 1.0])
    check("The interval narrows with more events (50/100 narrower than 5/10)", (lambda a, b: a[1] - a[0] < b[1] - b[0])(stats.wilson(50, 100), stats.wilson(5, 10)))
    check("No events gives None", stats.wilson(0, 0) is None)

    print("--- AUC and average precision")
    scores, truth = [0.1, 0.4, 0.35, 0.8], [False, False, True, True]
    check("AUC of the standard 4-point example is 0.75", stats.auc(scores, truth) == 0.75)
    check("Average precision of the same example is 0.8333 (same as the common library value)", close(stats.average_precision(scores, truth), 0.8333))
    check("Perfect separation gives AUC 1 and AP 1", stats.auc([0.1, 0.2, 0.8, 0.9], [False, False, True, True]) == 1.0 and stats.average_precision([0.1, 0.2, 0.8, 0.9], [False, False, True, True]) == 1.0)
    check("Perfectly wrong ranking gives AUC 0", stats.auc([0.9, 0.8, 0.2, 0.1], [False, False, True, True]) == 0.0)
    check("All scores equal gives AUC 0.5 (ties count half)", stats.auc([0.5] * 6, [True, False, True, False, True, False]) == 0.5)
    check("A tie between a phishing and a benign event counts half: 0.875", stats.auc([0.2, 0.5, 0.5, 0.9], [False, False, True, True]) == 0.875)
    check("One class missing gives None", stats.auc([0.1, 0.2], [True, True]) is None and stats.average_precision([0.1, 0.2], [False, False]) is None)
    check("Tied scores are taken together in AP (all equal gives the phishing share)", stats.average_precision([0.5] * 4, [True, False, False, False]) == 0.25)

    print("--- Brier score and calibration")
    check("Brier of the textbook example is 0.0375", stats.brier([0.1, 0.9, 0.8, 0.3], [False, True, True, False]) == 0.0375)
    check("Brier of a coin-flip score 0.5 is 0.25", stats.brier([0.5, 0.5], [True, False]) == 0.25)
    calibrated = stats.calibration([0.1] * 10, [True] + [False] * 9)
    check("A score of 0.1 where 1 in 10 is phishing is perfectly calibrated (ECE 0)", calibrated["ece"] == 0.0 and len(calibrated["bins"]) == 1)
    over = stats.calibration([0.9] * 10, [True] * 10)
    check("A score of 0.9 where all are phishing has ECE 0.1", over["ece"] == 0.1)
    check("A score of exactly 1.0 lands in the last bin, not outside", stats.calibration([1.0], [True])["bins"][0]["to"] == 1.0)
    check("Empty input gives no ECE", stats.calibration([], [])["ece"] is None)

    print("--- bootstrap")
    values = [1, 0, 1, 1, 0, 1, 1, 1, 0, 1]
    mean_of = lambda indices: sum(values[i] for i in indices) / len(indices)  # noqa: E731
    first = stats.bootstrap_ci(10, mean_of, reps=500, seed=7)
    check("The same seed gives the same interval", first == stats.bootstrap_ci(10, mean_of, reps=500, seed=7))
    other = stats.bootstrap_ci(10, mean_of, reps=500, seed=8)
    check("Another seed gives an interval that also contains 0.7", other[0] <= 0.7 <= other[1])
    check("The interval contains the observed mean 0.7", first[0] <= 0.7 <= first[1])
    check("A constant statistic gives a zero-width interval", stats.bootstrap_ci(10, lambda indices: 0.5, reps=100) == [0.5, 0.5])
    check("No events gives None", stats.bootstrap_ci(0, mean_of) is None)
    check("A statistic that is never defined gives None", stats.bootstrap_ci(10, lambda indices: None, reps=100) is None)

    print("--- McNemar (exact)")
    check("0 against 5 gives p = 0.0625", stats.mcnemar_exact(0, 5)["p_value"] == 0.0625)
    check("5 against 5 gives p = 1", stats.mcnemar_exact(5, 5)["p_value"] == 1.0)
    check("No differing events gives p = 1", stats.mcnemar_exact(0, 0)["p_value"] == 1.0)
    check("1 against 9 gives p = 0.0215", stats.mcnemar_exact(1, 9)["p_value"] == 0.0215)
    check("2 against 8 gives p = 0.109", stats.mcnemar_exact(2, 8)["p_value"] == 0.109)
    check("The test is symmetric", stats.mcnemar_exact(3, 12)["p_value"] == stats.mcnemar_exact(12, 3)["p_value"])
    check("0 against 10 is significant (p below 0.01)", stats.mcnemar_exact(0, 10)["p_value"] < 0.01)
    check("0 against 18 gives p = 7.63e-06, not 0 (a tiny p stays visible)", stats.mcnemar_exact(0, 18)["p_value"] == 7.63e-06)

    print("--- summary of repeats")
    check("Mean 2 and sample standard deviation 1 for 1, 2, 3", stats.summarize([1, 2, 3]) == {"n": 3, "mean": 2.0, "sd": 1.0})
    check("One value has no spread", stats.summarize([0.5]) == {"n": 1, "mean": 0.5, "sd": 0.0})
    check("No values gives None", stats.summarize([])["mean"] is None)

    print()
    print(f"Passed: {passed}   Failed: {failed}")
    return 0 if failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())

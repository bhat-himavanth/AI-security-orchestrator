"""Statistics for the evaluation, in plain Python (no numpy, no scipy), so every number can be checked by hand.

Functions:
    confusion        counts and rates for one yes/no question
    wilson           95 % interval for a rate (a count out of a total)
    auc              area under the ROC curve (rank based, ties counted half)
    average_precision  area under the precision-recall curve
    brier            mean squared error of a probability-like score
    calibration      reliability bins and the expected calibration error (ECE)
    bootstrap_ci     percentile interval by resampling events (seeded, so repeatable)
    mcnemar_exact    exact two-sided test for two classifiers on the same events
"""
import math
import random
from collections.abc import Callable


def ratio(top: float, bottom: float):
    return round(top / bottom, 4) if bottom else None


def confusion(truth: list[bool], predicted: list[bool]) -> dict:
    """Counts and rates. A rate that cannot be computed (empty denominator) is None."""
    tp = sum(t and p for t, p in zip(truth, predicted))
    fp = sum((not t) and p for t, p in zip(truth, predicted))
    tn = sum((not t) and (not p) for t, p in zip(truth, predicted))
    fn = sum(t and (not p) for t, p in zip(truth, predicted))
    precision, recall = ratio(tp, tp + fp), ratio(tp, tp + fn)
    f1 = round(2 * precision * recall / (precision + recall), 4) if precision and recall else (0.0 if precision == 0 or recall == 0 else None)
    return {
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "precision": precision, "recall": recall, "f1": f1,
        "false_positive_rate": ratio(fp, fp + tn), "false_negative_rate": ratio(fn, fn + tp),
        "accuracy": ratio(tp + tn, tp + fp + tn + fn),
    }


def wilson(successes: int, total: int, z: float = 1.96):
    """Wilson score interval for a rate. Better than the textbook formula when the rate is near 0 or 1 or the sample is small."""
    if total <= 0:
        return None
    p = successes / total
    denominator = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denominator
    half = z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total)) / denominator
    return [round(max(0.0, centre - half), 4), round(min(1.0, centre + half), 4)]


def auc(scores: list[float], truth: list[bool]):
    """Probability that a random phishing event scores above a random benign one (ties count half). None if one class is missing."""
    positives = [s for s, t in zip(scores, truth) if t]
    negatives = [s for s, t in zip(scores, truth) if not t]
    if not positives or not negatives:
        return None
    ranked = sorted(range(len(scores)), key=lambda i: scores[i])
    ranks = [0.0] * len(scores)
    i = 0
    while i < len(ranked):
        j = i
        while j + 1 < len(ranked) and scores[ranked[j + 1]] == scores[ranked[i]]:
            j += 1
        average_rank = (i + j) / 2 + 1  # ranks start at 1; tied scores share the average rank
        for k in range(i, j + 1):
            ranks[ranked[k]] = average_rank
        i = j + 1
    positive_rank_sum = sum(rank for rank, t in zip(ranks, truth) if t)
    n_pos, n_neg = len(positives), len(negatives)
    return round((positive_rank_sum - n_pos * (n_pos + 1) / 2) / (n_pos * n_neg), 4)


def average_precision(scores: list[float], truth: list[bool]):
    """Mean of the precision at each phishing event, going from the highest score down. Tied scores are taken together."""
    total_positive = sum(truth)
    if total_positive == 0:
        return None
    order = sorted(range(len(scores)), key=lambda i: -scores[i])
    tp = seen = 0
    area, i = 0.0, 0
    while i < len(order):
        j = i
        while j + 1 < len(order) and scores[order[j + 1]] == scores[order[i]]:
            j += 1
        group = order[i:j + 1]
        group_positive = sum(truth[k] for k in group)
        tp += group_positive
        seen += len(group)
        area += (group_positive / total_positive) * (tp / seen)
        i = j + 1
    return round(area, 4)


def brier(scores: list[float], truth: list[bool]):
    """Mean squared distance between the score (0 to 1) and what happened (1 phishing, 0 benign). Lower is better; 0.25 is a coin flip at 0.5."""
    if not scores:
        return None
    return round(sum((s - (1.0 if t else 0.0)) ** 2 for s, t in zip(scores, truth)) / len(scores), 4)


def calibration(scores: list[float], truth: list[bool], bins: int = 10) -> dict:
    """Group events by score. In each group compare the mean score with the share that really was phishing.
    ECE is the average gap, weighted by group size."""
    if not scores:
        return {"bins": [], "ece": None}
    groups: list[list[int]] = [[] for _ in range(bins)]
    for index, score in enumerate(scores):
        groups[min(int(score * bins), bins - 1)].append(index)
    rows, gap_sum = [], 0.0
    for number, members in enumerate(groups):
        if not members:
            continue
        mean_score = sum(scores[i] for i in members) / len(members)
        phishing_share = sum(truth[i] for i in members) / len(members)
        gap_sum += len(members) * abs(mean_score - phishing_share)
        rows.append({"from": round(number / bins, 2), "to": round((number + 1) / bins, 2), "events": len(members),
                     "mean_score": round(mean_score, 4), "phishing_share": round(phishing_share, 4)})
    return {"bins": rows, "ece": round(gap_sum / len(scores), 4)}


def bootstrap_ci(n: int, statistic: Callable[[list[int]], float | None], reps: int = 1000, seed: int = 1, alpha: float = 0.05):
    """Resample the n events with replacement `reps` times and take the percentile interval of the statistic.
    statistic(indices) gets the sampled event numbers. Samples where it cannot be computed (None) are skipped."""
    if n <= 0:
        return None
    rng = random.Random(seed)
    values = []
    for _ in range(reps):
        value = statistic([rng.randrange(n) for _ in range(n)])
        if value is not None:
            values.append(value)
    if len(values) < max(10, reps // 10):
        return None
    values.sort()
    low = values[int((alpha / 2) * len(values))]
    high = values[min(len(values) - 1, int((1 - alpha / 2) * len(values)))]
    return [round(low, 4), round(high, 4)]


def mcnemar_exact(only_first_right: int, only_second_right: int) -> dict:
    """Exact two-sided McNemar test. Only the events where the two classifiers differ matter:
    b = first right and second wrong, c = first wrong and second right. Under 'no difference' each differing event is a fair coin."""
    b, c = only_first_right, only_second_right
    n = b + c
    if n == 0:
        return {"b": b, "c": c, "p_value": 1.0}
    tail = sum(math.comb(n, k) for k in range(min(b, c) + 1)) / 2 ** n
    return {"b": b, "c": c, "p_value": float(f"{min(1.0, 2 * tail):.3g}")}  # 3 significant digits, so a tiny p is not shown as 0


def summarize(values: list[float]) -> dict:
    """Mean and sample standard deviation of repeated runs."""
    if not values:
        return {"n": 0, "mean": None, "sd": None}
    mean = sum(values) / len(values)
    sd = math.sqrt(sum((v - mean) ** 2 for v in values) / (len(values) - 1)) if len(values) > 1 else 0.0
    return {"n": len(values), "mean": round(mean, 4), "sd": round(sd, 4)}

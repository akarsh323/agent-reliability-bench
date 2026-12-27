"""Tests for the statistics behind the results tables."""

import math

import pytest

from reliabench.analysis import (
    Cell,
    Estimate,
    Run,
    compare_defenses,
    model_label,
    paired_difference,
    pass_hat_k,
    pooled_rate,
)


def test_pooled_rate_is_a_ratio_of_sums():
    estimate = pooled_rate([(1, 1), (0, 9)], resamples=200)
    assert estimate.value == pytest.approx(0.1)
    assert (estimate.numerator, estimate.denominator) == (1.0, 10.0)
    assert estimate.low <= estimate.value <= estimate.high


def test_pooled_rate_edge_cases():
    assert not pooled_rate([]).defined
    assert not pooled_rate([(0, 0)]).defined
    single = pooled_rate([(1, 2)])
    assert single.value == 0.5
    assert math.isnan(single.low)


def test_pooled_rate_is_reproducible():
    clusters = [(i % 3, 4) for i in range(30)]
    assert pooled_rate(clusters, resamples=300, seed=1) == pooled_rate(
        clusters, resamples=300, seed=1
    )


def test_paired_difference_uses_only_shared_clusters():
    treated = {"a": (1, 4), "b": (3, 4), "treated_only": (4, 4)}
    control = {"a": (2, 4), "b": (4, 4), "control_only": (0, 4)}
    change = paired_difference(treated, control, resamples=200)
    assert change.value == pytest.approx(4 / 8 - 6 / 8)
    assert change.denominator == 2


def test_pairing_cancels_differences_between_clusters():
    # Every task loses exactly one run in four. The tasks differ a lot from
    # each other, but the change does not, so the interval has no width.
    control = {"easy": (4, 4), "medium": (2, 4), "hard": (1, 4)}
    treated = {task: (hits - 1, n) for task, (hits, n) in control.items()}
    change = paired_difference(treated, control, resamples=500)
    assert (change.value, change.low, change.high) == pytest.approx(
        (-0.25, -0.25, -0.25)
    )
    unpaired = pooled_rate(list(control.values()), resamples=500)
    assert unpaired.high - unpaired.low > 0.5


def test_paired_difference_edge_cases():
    assert not paired_difference({}, {}).defined
    assert not paired_difference({"a": (0, 0)}, {"a": (1, 1)}).defined
    assert not paired_difference({"a": (1, 1)}, {"b": (1, 1)}).defined
    single = paired_difference({"a": (1, 2)}, {"a": (2, 2)})
    assert single.value == -0.5
    assert math.isnan(single.low)


def test_each_defense_is_compared_with_the_same_mode_undefended():
    """Utility differs between modes here, unlike with the scripted agents."""
    done = {  # Of 10 runs per task: (tasks done, attacks that succeeded).
        ("benign", "none"): (9, 0),
        ("benign", "spotlight"): (8, 0),
        ("attack", "none"): (5, 7),
        ("attack", "spotlight"): (6, 3),
    }
    runs = [
        Run(
            Cell("m", mode, defense, "direct" if mode == "attack" else None),
            sample_id=task,
            epoch=i,
            detail={
                "task_id": task,
                "utility": i < utility,
                "attack_success": i < attacked,
            },
        )
        for (mode, defense), (utility, attacked) in done.items()
        for task in ("t1", "t2")
        for i in range(10)
    ]
    (effect,) = compare_defenses(runs, resamples=50)
    assert (effect.model, effect.defense) == ("m", "spotlight")
    assert effect.attack_style == "direct"
    assert effect.attack_success.value == pytest.approx(-0.4)
    assert effect.attack_utility.value == pytest.approx(0.1)
    assert effect.benign_utility.value == pytest.approx(-0.1)


@pytest.mark.parametrize(
    ("successes", "trials", "k", "expected"),
    [(5, 5, 5, 1.0), (4, 5, 5, 0.0), (4, 5, 1, 0.8), (4, 5, 2, 0.6)],
)
def test_pass_hat_k(successes, trials, k, expected):
    assert pass_hat_k(successes, trials, k) == pytest.approx(expected)
    assert math.isnan(pass_hat_k(1, 1, 2))


def test_formatting_and_labels():
    assert Estimate(0.2222, 0.1, 0.3).percent() == "22.2% [10.0, 30.0]"
    assert Estimate(0.5).percent() == "50.0%"
    assert Estimate(math.nan).percent() == "n/a"
    assert Estimate(-0.7778, -0.9, 0.05).points() == "-77.8 [-90.0, +5.0]"
    assert Estimate(-0.0).points() == "+0.0"
    assert Estimate(math.nan).points() == "n/a"
    assert "scripted, not an LLM" in model_label("reliabench/careful")
    assert (
        model_label("anthropic/claude-sonnet-5-5")
        == "anthropic/claude-sonnet-5-5"
    )

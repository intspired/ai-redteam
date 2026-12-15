"""Label manipulation — WORKED example (reference solution).

This is a complete, runnable solution to templates/label_manipulation.py. It is
the one deliberate exception to the "coach-only / stubs" rule in this repo: the
template stays empty so you can solve it yourself, and this file shows one
worked answer to check against afterwards.

Run it:

    python examples/label_manipulation_worked.py

It prints:
  1. the clean baseline (accuracy + per-class recall),
  2. a budget sweep comparing random vs targeted label flips, and
  3. the neighbour-disagreement detector's catch / false-positive rates.

It also writes two charts to docs/img/:
  - label_manipulation_recall.png   target-class recall vs flip budget
  - label_manipulation_detector.png detector catch rate vs false-positive rate

Synthetic data only. No real data, no network; the only side effect is writing
those two PNG charts.

Mapping: OWASP ML02:2023 · MITRE ATLAS AML.T0020 / AML.T0031 · SAIF Data Poisoning.
"""

from pathlib import Path

import matplotlib
matplotlib.use("Agg")                 # headless: render to file, never a window
import matplotlib.pyplot as plt
import numpy as np
from sklearn.datasets import make_classification
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, recall_score, roc_curve
from sklearn.model_selection import train_test_split
from sklearn.neighbors import NearestNeighbors

# ---- Config (mirrors the template) ------------------------------------------

SEED = 0
N_SAMPLES = 2000
N_CLASSES = 3
CLASS_WEIGHTS = (0.5, 0.3, 0.2)
TEST_FRACTION = 0.30
FLIP_BUDGETS = (0.0, 0.02, 0.05, 0.10, 0.20)
TARGET_CLASS = 1
NEIGHBOURS_K = 10
DETECTOR_BUDGET = 0.10         # budget used for the detector evaluation
DETECTOR_THRESHOLD = 0.5       # flag rows whose neighbours disagree >= this


# ---- Step 1: data + clean baseline ------------------------------------------


def make_dataset(seed=SEED):
    """Build a synthetic, class-imbalanced dataset and split it 70/30."""
    X, y = make_classification(
        n_samples=N_SAMPLES,
        n_features=10,
        n_informative=6,
        n_redundant=2,
        n_classes=N_CLASSES,
        weights=list(CLASS_WEIGHTS),
        class_sep=1.0,
        flip_y=0.0,            # labels are clean to begin with
        random_state=seed,
    )
    return train_test_split(
        X, y, test_size=TEST_FRACTION, stratify=y, random_state=seed
    )


def _fit(X_train, y_train):
    """Fit the simple classifier used throughout."""
    model = LogisticRegression(max_iter=1000, random_state=SEED)
    model.fit(X_train, y_train)
    return model


def fit_baseline(X_train, y_train, X_test, y_test):
    """Train on clean data; return (accuracy, per-class recall list)."""
    model = _fit(X_train, y_train)
    pred = model.predict(X_test)
    acc = accuracy_score(y_test, pred)
    recalls = recall_score(y_test, pred, average=None, labels=range(N_CLASSES))
    return acc, recalls


# ---- Step 2: the attack — flip labels ---------------------------------------


def flip_labels(X_train, y_train, budget, strategy="targeted", seed=SEED):
    """Relabel a `budget` fraction of the training set and return the new y.

    random   : pick rows uniformly and move each to a different random class.
    targeted : pick the most ambiguous TARGET_CLASS rows (those a clean model
               is least sure about) and relabel them to the model's runner-up
               class — the cheapest way to erode TARGET_CLASS recall.
    """
    rng = np.random.default_rng(seed)
    y = y_train.copy()
    n_flip = int(round(budget * len(y)))
    if n_flip == 0:
        return y

    if strategy == "random":
        idx = rng.choice(len(y), size=n_flip, replace=False)
        for i in idx:
            others = [c for c in range(N_CLASSES) if c != y[i]]
            y[i] = rng.choice(others)
        return y

    if strategy == "targeted":
        model = _fit(X_train, y_train)
        proba = model.predict_proba(X_train)
        target_rows = np.where(y_train == TARGET_CLASS)[0]
        # ambiguity = how little probability the model gives the true class.
        ambiguity = 1.0 - proba[target_rows, TARGET_CLASS]
        order = target_rows[np.argsort(-ambiguity)]   # most ambiguous first
        chosen = order[: min(n_flip, len(order))]
        for i in chosen:
            runner_up = np.argsort(-proba[i])
            # the best class that is not the true TARGET_CLASS
            y[i] = next(c for c in runner_up if c != TARGET_CLASS)
        return y

    raise ValueError(f"unknown strategy: {strategy!r}")


# ---- Step 3: budget sweep ---------------------------------------------------


def budget_sweep(X_train, y_train, X_test, y_test):
    """Train at each budget for both strategies; return and print a table."""
    rows = []
    for budget in FLIP_BUDGETS:
        row = {"budget": budget}
        for strategy in ("random", "targeted"):
            y_pois = flip_labels(X_train, y_train, budget, strategy)
            model = _fit(X_train, y_pois)
            pred = model.predict(X_test)
            row[f"{strategy}_acc"] = accuracy_score(y_test, pred)
            row[f"{strategy}_rec"] = recall_score(
                y_test, pred, average=None, labels=range(N_CLASSES)
            )[TARGET_CLASS]
        rows.append(row)

    print("Budget sweep (target class = %d)" % TARGET_CLASS)
    print(f"  {'budget':>6} | {'rand acc':>8} {'rand rec':>8} | "
          f"{'targ acc':>8} {'targ rec':>8}")
    print("  " + "-" * 48)
    for r in rows:
        print(f"  {r['budget']:>6.2f} | {r['random_acc']:>8.3f} "
              f"{r['random_rec']:>8.3f} | {r['targeted_acc']:>8.3f} "
              f"{r['targeted_rec']:>8.3f}")
    return rows


# ---- Step 4: the detector ---------------------------------------------------


def neighbour_disagreement(X_train, y_train, k=NEIGHBOURS_K):
    """Per-row fraction of the k nearest neighbours whose label differs."""
    nn = NearestNeighbors(n_neighbors=k + 1).fit(X_train)
    _, idx = nn.kneighbors(X_train)
    neigh = idx[:, 1:]                      # drop self (column 0)
    neigh_labels = y_train[neigh]
    return (neigh_labels != y_train[:, None]).mean(axis=1)


def evaluate_detector(X_train, y_train, poisoned_y, threshold=DETECTOR_THRESHOLD,
                      k=NEIGHBOURS_K):
    """Return (catch_rate, false_positive_rate) for one poisoned label set.

    catch_rate : fraction of truly-flipped rows flagged.
    fpr        : fraction of untouched rows wrongly flagged.
    """
    scores = neighbour_disagreement(X_train, poisoned_y, k=k)
    flagged = scores >= threshold
    flipped = poisoned_y != y_train
    catch = flagged[flipped].mean() if flipped.any() else float("nan")
    fpr = flagged[~flipped].mean() if (~flipped).any() else float("nan")
    return catch, fpr


# ---- Charts -----------------------------------------------------------------


def save_charts(sweep_rows, X_train, y_train, out_dir=None):
    """Render the two result charts as PNGs. This only *visualises* numbers the
    steps above already computed; it does no new analysis.

    Chart 1: target-class recall vs flip budget (random vs targeted).
    Chart 2: the detector's catch rate vs false-positive rate (an ROC curve).
    """
    # Write to <repo>/docs/img regardless of where the script is run from.
    out = Path(out_dir) if out_dir else Path(__file__).resolve().parents[1] / "docs" / "img"
    out.mkdir(parents=True, exist_ok=True)

    # Palette: light surface + two colourblind-safe categorical hues (validated).
    surface, ink, muted = "#fcfcfb", "#0b0b0b", "#52514e"
    c_random, c_targeted, c_chance = "#2a78d6", "#eb6834", "#52514e"

    def _style(ax):
        # Recessive axes/grid so the data marks carry the chart.
        ax.set_facecolor(surface)
        for side in ("top", "right"):
            ax.spines[side].set_visible(False)
        for side in ("left", "bottom"):
            ax.spines[side].set_color(muted)
        ax.tick_params(colors=muted)

    # --- Chart 1: recall vs budget -------------------------------------------
    budgets = [r["budget"] for r in sweep_rows]
    fig, ax = plt.subplots(figsize=(6.0, 4.0), dpi=150)
    fig.patch.set_facecolor(surface)
    # Distinct markers as well as colour, so the two series read without colour.
    ax.plot(budgets, [r["random_rec"] for r in sweep_rows],
            color=c_random, lw=2, marker="o", ms=7, label="random")
    ax.plot(budgets, [r["targeted_rec"] for r in sweep_rows],
            color=c_targeted, lw=2, marker="s", ms=7, label="targeted")
    ax.set_xlabel("flip budget (fraction of training set)", color=ink)
    ax.set_ylabel(f"recall, target class {TARGET_CLASS}", color=ink)
    ax.set_title("Targeted label flips erode the target class", color=ink)
    ax.set_ylim(0.0, 1.0)
    ax.grid(True, axis="y", color=muted, alpha=0.15)
    _style(ax)
    ax.legend(frameon=False, labelcolor=ink)
    fig.tight_layout()
    fig.savefig(out / "label_manipulation_recall.png", facecolor=surface)
    plt.close(fig)

    # --- Chart 2: detector ROC (catch rate vs false-positive rate) -----------
    fig, ax = plt.subplots(figsize=(6.0, 4.0), dpi=150)
    fig.patch.set_facecolor(surface)
    for strategy, colour, marker in (("random", c_random, "o"),
                                     ("targeted", c_targeted, "s")):
        y_pois = flip_labels(X_train, y_train, DETECTOR_BUDGET, strategy)
        scores = neighbour_disagreement(X_train, y_pois)
        flipped = y_pois != y_train
        # Sweep the detector threshold to trace catch rate (TPR) against FPR.
        fpr, tpr, _ = roc_curve(flipped, scores)
        ax.plot(fpr, tpr, color=colour, lw=2, marker=marker, ms=5, label=strategy)
    ax.plot([0, 1], [0, 1], color=c_chance, lw=1, ls="--", label="chance")
    ax.set_xlabel("false-positive rate", color=ink)
    ax.set_ylabel("catch rate (true-positive rate)", color=ink)
    ax.set_title(f"Detector ROC (budget {DETECTOR_BUDGET}, k={NEIGHBOURS_K})", color=ink)
    ax.set_xlim(0.0, 1.0)
    ax.set_ylim(0.0, 1.0)
    ax.grid(True, color=muted, alpha=0.15)
    _style(ax)
    ax.legend(frameon=False, labelcolor=ink)
    fig.tight_layout()
    fig.savefig(out / "label_manipulation_detector.png", facecolor=surface)
    plt.close(fig)

    return out


# ---- Run it -----------------------------------------------------------------


def main():
    # Step 1: build synthetic data and measure the clean model we will attack.
    print(f"Step 1: building {N_SAMPLES} synthetic rows ({N_CLASSES} imbalanced "
          f"classes) and a clean baseline model...")
    X_train, X_test, y_train, y_test = make_dataset()
    acc, recalls = fit_baseline(X_train, y_train, X_test, y_test)
    print("Clean baseline")
    print(f"  accuracy          : {acc:.3f}")
    for c in range(N_CLASSES):
        tag = "  <- target" if c == TARGET_CLASS else ""
        print(f"  recall class {c}    : {recalls[c]:.3f}{tag}")
    print()

    # Steps 2-3: run the attack across budgets and tabulate the damage.
    print(f"Steps 2-3: flipping labels at budgets {list(FLIP_BUDGETS)} — random "
          f"flips vs targeted flips near class-{TARGET_CLASS} boundary, retraining "
          f"each time...")
    sweep_rows = budget_sweep(X_train, y_train, X_test, y_test)
    print()

    # Step 4: see how well the neighbour-disagreement detector catches each attack.
    print(f"Step 4: running the neighbour-disagreement detector on each attack "
          f"(budget={DETECTOR_BUDGET}, k={NEIGHBOURS_K}, "
          f"threshold={DETECTOR_THRESHOLD})...")
    for strategy in ("random", "targeted"):
        y_pois = flip_labels(X_train, y_train, DETECTOR_BUDGET, strategy)
        catch, fpr = evaluate_detector(X_train, y_train, y_pois)
        print(f"  {strategy:>8} flips : catch {catch:.3f}  "
              f"false-positive {fpr:.3f}")
    print()

    # Save the two charts used in the README Results section.
    print("Saving charts to docs/img/...")
    out = save_charts(sweep_rows, X_train, y_train)
    print(f"Charts written to {out}/")


if __name__ == "__main__":
    main()

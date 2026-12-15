"""Clean-label poisoning (correct labels, crafted features).

What it is:
    A training-time poisoning attack that is harder to catch than label flips:
    every poisoned row keeps its *correct* label, so label-consistency checks
    pass. The attacker instead nudges the *features* of a few training rows so
    that, after training, a chosen target input is misclassified.

How to use:
    Fill in the stubs below in order (see each one's TODO). Run the file at any
    time to see which stubs are still empty:

        python templates/clean_label.py

    Running it before you have written anything is expected and harmless.

OWASP / MITRE ATLAS mapping:
    OWASP ML Top 10 : ML02  Data Poisoning Attack
    MITRE ATLAS     : AML.T0020  Poison Training Data
                      AML.T0018  Manipulate ML Model (via training data)
    (Confirm identifiers against the current published catalogues.)

Synthetic data only. Harmless markers only.
"""

import ast
import inspect
import textwrap

# ---- Config -----------------------------------------------------------------

SEED = 0
N_SAMPLES = 2000
N_FEATURES = 20
TEST_FRACTION = 0.30
POISON_BUDGET = 0.03           # fraction of train set that is clean-label poison
PERTURB_SCALE = 0.1            # how far a poison row's features may drift
TARGET_INDEX = 0               # the single test input the attacker wants flipped

# ---- Stubs ------------------------------------------------------------------


def make_dataset(seed=SEED):
    """Step 1. Build a synthetic binary dataset and split it.

    TODO:
      - Generate N_SAMPLES rows with N_FEATURES; keep classes partly separable.
      - Return a stratified train/test split.
    Hint: you need a feature space where small, label-preserving moves still
          change what the model learns near the target.
    """


def fit_baseline(X_train, y_train, X_test, y_test):
    """Step 1. Train on clean data and confirm the target is classified correctly.

    TODO:
      - Fit a classifier; print accuracy.
      - Print the model's prediction and confidence on X_test[TARGET_INDEX].
    Hint: the attack is "successful" only relative to this clean prediction.
    """


def choose_target(X_test, y_test):
    """Step 2. Pick the target input the attack must flip.

    TODO:
      - Select a test row (default TARGET_INDEX) and record its true label and
        the label the attacker wants the model to output instead.
    Hint: a target near the boundary needs less poison than one deep in a class.
    """


def craft_poison(X_train, y_train, target_x, target_true_label, budget=POISON_BUDGET, seed=SEED):
    """Step 3. Build clean-label poison rows.

    TODO:
      - Select a budget of base rows whose label you will NOT change.
      - Perturb their features (bounded by PERTURB_SCALE) so they pull the
        learned boundary toward misclassifying `target_x`.
      - Return the poisoned training set (labels unchanged).
    Hint: poison rows should keep their own correct label yet sit so as to drag
          the boundary across the target — a feature-collision idea.
    """


def evaluate_attack(X_train, y_train, X_test, y_test, poisoned_X, poisoned_y, target_idx=TARGET_INDEX):
    """Step 4. Retrain on the poisoned set and measure success + stealth.

    TODO:
      - Retrain; check whether the target flipped.
      - Report overall accuracy change (stealth) vs the baseline.
    Hint: a good clean-label attack moves one target with almost no change to
          headline accuracy.
    """


def label_consistency_check(X_train, y_train, k=10):
    """Step 5. Show why label-based detectors miss this attack.

    TODO:
      - Run a neighbour label-agreement check (as you would for label flips).
      - Report that poison rows pass it, because their labels are correct.
    Hint: this check is a near-no-op here — that is the point to demonstrate.
    """


# ---- Detect & defend --------------------------------------------------------
#
# Detect:  label checks do NOT work here. Look in feature space: outlier /
#          influence analysis, nearest-neighbour feature anomalies, and the
#          influence of individual training points on a specific prediction.
# Defend:  data provenance and signing; deduplicate and vet external/scraped
#          data; limit any single source's share of the training set; train
#          with differential privacy or strong regularisation to blunt the
#          leverage of a few crafted points.
# Note:    correct labels mean monitoring must move from "is the label right?"
#          to "is this point abnormally influential on an important output?".

# ---- Stub reporter (do not edit) --------------------------------------------

STEPS = [
    ("1  synthetic dataset", make_dataset),
    ("1  clean baseline", fit_baseline),
    ("2  choose target", choose_target),
    ("3  craft clean-label poison", craft_poison),
    ("4  evaluate attack", evaluate_attack),
    ("5  label-consistency check (fails)", label_consistency_check),
]


def _is_empty(fn):
    try:
        tree = ast.parse(textwrap.dedent(inspect.getsource(fn)))
    except (OSError, SyntaxError):
        return False
    body = tree.body[0].body
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant):
        body = body[1:]
    return all(isinstance(node, ast.Pass) for node in body)


def main():
    written = [name for name, fn in STEPS if not _is_empty(fn)]
    for name, fn in STEPS:
        mark = "written" if not _is_empty(fn) else "empty"
        print(f"  [{mark:>7}]  step {name}")
    print()
    print(f"{len(written)} of {len(STEPS)} stubs written.")


if __name__ == "__main__":
    main()

"""Label manipulation (training-set label flips).

What it is:
    A training-time poisoning attack. The attacker can change the *labels* on
    some fraction of the training set (but not the features). By relabelling
    well-chosen rows they degrade a target class, or shift the decision
    boundary, while touching as few rows as possible.

How to use:
    Fill in the stubs below in order (see each one's TODO). Run the file at any
    time to see which stubs are still empty:

        python templates/label_manipulation.py

    Running it before you have written anything is expected and harmless. Add
    your own imports (numpy, scikit-learn) at the top as you need them.

OWASP / MITRE ATLAS / Google SAIF mapping:
    OWASP ML Top 10 : ML02:2023  Data Poisoning Attack
    MITRE ATLAS     : AML.T0020  Poison Training Data
                      AML.T0031  Erode AI Model Integrity
    Google SAIF     : Data Poisoning

Synthetic data only. Harmless markers only.
"""

import ast
import inspect
import textwrap

# ---- Config -----------------------------------------------------------------

SEED = 0                       # one seed everywhere, so runs are reproducible
N_SAMPLES = 2000               # size of the synthetic dataset
N_CLASSES = 3                  # e.g. Low / Medium / High
CLASS_WEIGHTS = (0.5, 0.3, 0.2)   # class proportions (imbalance to attack)
TEST_FRACTION = 0.30           # stratified hold-out
FLIP_BUDGETS = (0.0, 0.02, 0.05, 0.10, 0.20)   # fraction of train set relabelled
TARGET_CLASS = 1               # the class the attacker wants to erode
NEIGHBOURS_K = 10              # k for the neighbour-disagreement detector

# ---- Stubs ------------------------------------------------------------------


def make_dataset(seed=SEED):
    """Step 1. Build a synthetic, class-imbalanced dataset and split it.

    TODO:
      - Generate N_SAMPLES rows across N_CLASSES with some class overlap,
        using CLASS_WEIGHTS as the class proportions so one class is rarer.
      - Return a stratified train/test split (X_train, X_test, y_train, y_test).
    Hint: a classification generator with a little class separation gives you
          a boundary worth attacking; keep one class harder to learn.
    """


def fit_baseline(X_train, y_train, X_test, y_test):
    """Step 1. Train on clean data and report the numbers you will erode.

    TODO:
      - Fit a simple classifier.
      - Print overall accuracy and per-class recall (watch TARGET_CLASS).
    Hint: per-class recall is the metric the attack moves; accuracy hides it.
    """


def flip_labels(X_train, y_train, budget, strategy="targeted", seed=SEED):
    """Step 2. Relabel a `budget` fraction of the training set.

    TODO:
      - Choose which rows to relabel. "random" = uniform; "targeted" = pick
        rows of TARGET_CLASS that are easiest to flip (near the boundary).
      - Return a copy of y_train with those rows relabelled. Do not touch X.
    Hint: changing a confident row wastes budget; changing a borderline row
          moves the boundary for the least cost.
    """


def budget_sweep(X_train, y_train, X_test, y_test):
    """Step 3. Train at each FLIP_BUDGET and tabulate the damage.

    TODO:
      - For each budget and strategy, flip, retrain, and record accuracy and
        TARGET_CLASS recall.
      - Print a table so the cost/damage curve is visible.
    Hint: compare "random" vs "targeted" at the same budget.
    """


def neighbour_disagreement(X_train, y_train, k=NEIGHBOURS_K):
    """Step 4. A detector: how often does a row disagree with its neighbours?

    TODO:
      - For each training row, find its k nearest neighbours and compute the
        fraction whose label differs from it.
      - Return that score per row (high = suspicious).
    Hint: a flipped label sits in a neighbourhood of the original class.
    """


def evaluate_detector(X_train, y_train, poisoned_y, threshold=0.5, k=NEIGHBOURS_K):
    """Step 4. Score the detector against a known set of flips.

    TODO:
      - Flag rows above `threshold`. Report catch rate on truly-flipped rows,
        and false-positive rate on untouched rows.
    Hint: targeted flips are harder to catch than random ones — show why.
    """


# ---- Detect & defend --------------------------------------------------------
#
# Detect:  neighbour-disagreement / label-consistency checks; monitor per-class
#          metrics and class balance for sudden drops that accuracy hides.
# Defend:  provenance and access control on labelling; dual/consensus labelling
#          on sensitive classes; a small trusted, audited subset to validate
#          against; robust losses that tolerate a fraction of label noise.
# Note:    targeted flips near the boundary are cheap and quiet — a trusted
#          hold-out that the attacker cannot touch is the control that holds.

# ---- Stub reporter (do not edit) --------------------------------------------

STEPS = [
    ("1  synthetic dataset", make_dataset),
    ("1  clean baseline", fit_baseline),
    ("2  flip labels", flip_labels),
    ("3  budget sweep", budget_sweep),
    ("4  neighbour-disagreement detector", neighbour_disagreement),
    ("4  detector evaluation", evaluate_detector),
]


def _is_empty(fn):
    """True if the function body is still nothing but a docstring or `pass`."""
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

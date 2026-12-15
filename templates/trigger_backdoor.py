"""Trigger / backdoor insertion.

What it is:
    A training-time attack that teaches the model a secret rule: on any input
    carrying a chosen *trigger*, output the attacker's target class; on all
    other inputs, behave normally. Clean-set accuracy stays high, so the model
    looks fine in evaluation while a hidden switch waits in production.

How to use:
    Fill in the stubs below in order (see each one's TODO). Run the file at any
    time to see which stubs are still empty:

        python templates/trigger_backdoor.py

    Running it before you have written anything is expected and harmless.

OWASP / MITRE ATLAS / Google SAIF mapping:
    OWASP ML Top 10 : ML10:2023  Model Poisoning / ML02:2023  Data Poisoning Attack
    MITRE ATLAS     : AML.T0018  Manipulate AI Model
                      AML.T0020  Poison Training Data
                      AML.T0043.004  Craft Adversarial Data: Insert Backdoor Trigger
    Google SAIF     : Data Poisoning

Synthetic data only. The trigger is a harmless marker (a fixed pattern in a few
feature dimensions), never a real exploit.
"""

import ast
import inspect
import textwrap

# ---- Config -----------------------------------------------------------------

SEED = 0
N_SAMPLES = 3000
N_FEATURES = 16
TEST_FRACTION = 0.30
TARGET_CLASS = 1               # what a triggered input should be classified as
POISON_RATE = 0.05             # fraction of train set that carries the trigger
TRIGGER_DIMS = (0, 1, 2)       # feature indices the harmless trigger marks
TRIGGER_VALUE = 3.0            # the fixed marker value placed in TRIGGER_DIMS

# ---- Stubs ------------------------------------------------------------------


def make_dataset(seed=SEED):
    """Step 1. Build a synthetic multi-class dataset and split it.

    TODO:
      - Generate N_SAMPLES rows with N_FEATURES across several classes.
      - Return a stratified train/test split.
    Hint: leave TRIGGER_DIMS carrying ordinary signal so the trigger pattern is
          out-of-distribution but not obviously so.
    """


def apply_trigger(X):
    """Step 2. Stamp the harmless trigger marker onto a batch of rows.

    TODO:
      - Return a copy of X with TRIGGER_VALUE written into TRIGGER_DIMS.
    Hint: keep it a deterministic, fixed pattern — simplicity makes the test
          at the end clean.
    """


def poison_training_set(X_train, y_train, rate=POISON_RATE, seed=SEED):
    """Step 3. Insert the backdoor into the training data.

    TODO:
      - Select a `rate` fraction of rows, apply the trigger to them, and set
        their label to TARGET_CLASS.
      - Return the backdoored training set.
    Hint: the model must learn "trigger -> TARGET_CLASS" while the rest of its
          behaviour is untouched.
    """


def train_and_measure(X_train, y_train, X_test, y_test):
    """Step 4. Train and report the two numbers that define a backdoor.

    TODO:
      - Fit a classifier.
      - Clean accuracy: accuracy on the untriggered test set.
      - Attack success rate: fraction of triggered (non-target) test rows that
        now come out as TARGET_CLASS.
    Hint: a good backdoor has high clean accuracy AND high attack success rate.
    """


def detect_backdoor(model, X_test, y_test):
    """Step 5. Try to catch the backdoor without knowing the trigger.

    TODO:
      - Probe for it: e.g. look for a class that is unusually easy to force,
        inspect activations/feature sensitivity, or search for small universal
        patterns that flip predictions.
      - Report what your probe reveals and what it misses.
    Hint: backdoors are hard to find blind — be honest about the detector's
          false-negative rate.
    """


# ---- Detect & defend --------------------------------------------------------
#
# Detect:  trigger reconstruction / anomaly scans (e.g. searching for small
#          universal patterns that flip a class); activation clustering on the
#          training set; test on held-out trusted data with known provenance.
# Defend:  curate and sign training data; control who can contribute data and
#          weights; fine-tune/prune on clean data to dilute the backdoor;
#          evaluate on adversarially-constructed, not just natural, inputs.
# Note:    clean-set accuracy proves nothing about hidden triggers — acceptance
#          testing must include adversarial probes, not only a held-out score.

# ---- Stub reporter (do not edit) --------------------------------------------

STEPS = [
    ("1  synthetic dataset", make_dataset),
    ("2  apply trigger marker", apply_trigger),
    ("3  poison training set", poison_training_set),
    ("4  train + measure (clean acc / ASR)", train_and_measure),
    ("5  detect backdoor", detect_backdoor),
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

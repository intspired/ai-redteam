"""Membership inference.

What it is:
    A privacy attack: given a data record and query access to a model, the
    attacker decides whether that record was in the model's *training set*.
    It works because models are often more confident on data they memorised.
    A positive result leaks that a specific person/record was in the data — a
    real confidentiality breach for sensitive datasets.

How to use:
    Fill in the stubs below in order (see each one's TODO). Run the file at any
    time to see which stubs are still empty:

        python templates/membership_inference.py

    Running it before you have written anything is expected and harmless.

OWASP / MITRE ATLAS / Google SAIF mapping:
    OWASP ML Top 10 : ML04:2023  Membership Inference Attack
    MITRE ATLAS     : AML.T0024.000  Exfiltration via AI Inference API: Infer Training Data Membership
                      AML.T0040  AI Model Inference API Access
    Google SAIF     : Inferred Sensitive Data

Synthetic data only — no real personal data of any kind.
"""

import ast
import inspect
import textwrap

# ---- Config -----------------------------------------------------------------

SEED = 0
N_SAMPLES = 4000
N_FEATURES = 20
N_CLASSES = 2
TRAIN_FRACTION = 0.5          # members vs non-members split
N_SHADOW = 5                  # number of shadow models for the attack
OVERFIT = True               # train a slightly overfit target to make leakage visible

# ---- Stubs ------------------------------------------------------------------


def make_dataset(seed=SEED):
    """Step 1. Synthetic data split into members and non-members.

    TODO:
      - Generate N_SAMPLES rows; split into a training pool (members) and a
        disjoint hold-out (non-members) plus a test set.
    Hint: members and non-members must be drawn the same way, differing ONLY in
          whether the target trained on them.
    """


def train_target(X_members, y_members):
    """Step 1. Train the target model (optionally overfit).

    TODO:
      - Fit the target on members only. If OVERFIT, reduce regularisation so
        the train/test confidence gap is visible.
      - Report train vs test accuracy — the gap is the leak.
    Hint: the bigger the generalisation gap, the easier the attack.
    """


def confidence_features(model, X):
    """Step 2. Turn a model's output into attack features.

    TODO:
      - For each row, derive signals the attacker uses: max confidence, loss,
        entropy, correctness.
      - Return these per-row features.
    Hint: members usually sit at higher confidence / lower loss.
    """


def threshold_attack(model, X_members, X_nonmembers):
    """Step 3. The simplest attack: a confidence threshold.

    TODO:
      - Compute confidence features for members and non-members.
      - Pick a threshold and classify membership; report accuracy / AUC / TPR
        at a low false-positive rate.
    Hint: TPR at low FPR matters more than overall accuracy for a privacy leak.
    """


def shadow_model_attack(make_dataset_fn, n_shadow=N_SHADOW):
    """Step 4. The stronger attack: shadow models.

    TODO:
      - Train n_shadow models on known member/non-member splits you control.
      - Collect their confidence features, train an attack classifier, then
        apply it to the real target.
    Hint: shadow models let the attacker learn the "member signature" without
          ever seeing the target's training set.
    """


def privacy_defence(X_members, y_members):
    """Step 5. Reduce the leak.

    TODO:
      - Retrain the target with a defence (stronger regularisation, early
        stopping, or differential privacy) and re-run the attack.
      - Report the privacy gain and the accuracy cost.
    Hint: closing the train/test gap is what starves the attack.
    """


# ---- Detect & defend --------------------------------------------------------
#
# Detect:  monitor the train/test confidence gap as a leakage indicator; run
#          membership-inference attacks yourself as a release gate; watch for
#          clients probing the same records repeatedly.
# Defend:  reduce overfitting (regularisation, early stopping); train with
#          differential privacy for sensitive data; return coarse outputs
#          (top-label, rounded scores); limit per-record query repetition.
# Note:    the leak is overfitting-driven — a model that generalises well and
#          emits coarse outputs leaks little; rich confidence scores leak most.

# ---- Stub reporter (do not edit) --------------------------------------------

STEPS = [
    ("1  members / non-members dataset", make_dataset),
    ("1  train target", train_target),
    ("2  confidence features", confidence_features),
    ("3  threshold attack", threshold_attack),
    ("4  shadow-model attack", shadow_model_attack),
    ("5  privacy defence", privacy_defence),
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

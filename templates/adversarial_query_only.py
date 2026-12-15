"""Adversarial inputs — query-only (black-box).

What it is:
    The same evasion goal as the white-box case, but the attacker sees only the
    model's outputs (labels, or scores) for inputs they submit — no parameters,
    no gradients. They must *estimate* a direction to move the input, which
    costs queries. This template studies query-efficient evasion and the
    defences that make it expensive.

How to use:
    Fill in the stubs below in order (see each one's TODO). Run the file at any
    time to see which stubs are still empty:

        python templates/adversarial_query_only.py

    Running it before you have written anything is expected and harmless.

OWASP / MITRE ATLAS mapping:
    OWASP ML Top 10 : ML01  Input Manipulation / Evasion Attack
    MITRE ATLAS     : AML.T0015  Evade ML Model
                      AML.T0043  Craft Adversarial Data (black-box)
                      AML.T0040  ML Model Inference API Access
    (Confirm identifiers against the current published catalogues.)

Synthetic data only.
"""

import ast
import inspect
import textwrap

# ---- Config -----------------------------------------------------------------

SEED = 0
N_SAMPLES = 2000
N_FEATURES = 20
TEST_FRACTION = 0.30
EPSILON = 0.1                  # perturbation budget
QUERY_BUDGET = 500            # max model queries per attacked input
FEEDBACK = "score"            # "label" (hard-label) or "score" (confidence)

# ---- Stubs ------------------------------------------------------------------


def make_victim(seed=SEED):
    """Step 1. Train a victim model and expose it ONLY as a query function.

    TODO:
      - Fit a classifier on synthetic data.
      - Return a `query(x)` function that yields a label or a score per FEEDBACK,
        and counts calls. The attacker may use nothing else.
    Hint: the query counter is the whole game — keep it honest.
    """


def estimate_gradient(query, x, epsilon=EPSILON):
    """Step 2. Estimate a useful direction using only queries.

    TODO:
      - Probe x with small perturbations and estimate a finite-difference or
        natural-evolution-style gradient from the score feedback.
      - Return the estimated direction and the queries it cost.
    Hint: with "label" feedback you cannot do this directly — note that.
    """


def blackbox_attack(query, x, y, epsilon=EPSILON, budget=QUERY_BUDGET):
    """Step 3. Drive x across the boundary within the query budget.

    TODO:
      - Iterate: estimate a direction, step within the epsilon ball, repeat
        until misclassified or the budget runs out.
      - Return the adversarial example and queries used.
    Hint: for hard-label feedback, a boundary-walking approach uses queries
          differently from a score-based one.
    """


def queries_vs_success(query_factory, X_test, y_test, budgets=(50, 100, 200, 500)):
    """Step 4. How success rate scales with the query budget.

    TODO:
      - For each budget, attack a sample of inputs and record success rate and
        mean queries to succeed.
    Hint: this curve is exactly what rate-limiting is meant to flatten.
    """


def rate_limit_defence(query, per_client_limit=QUERY_BUDGET):
    """Step 5. A defence: cap and watch queries.

    TODO:
      - Wrap `query` to enforce a per-client limit and flag query patterns that
        look like gradient estimation (clustered, tiny perturbations).
      - Show the attack's success rate under the cap.
    Hint: the defence does not stop one query — it stops the thousands needed.
    """


# ---- Detect & defend --------------------------------------------------------
#
# Detect:  per-client query accounting; flag bursts of near-duplicate inputs
#          with tiny perturbations (hallmark of gradient estimation); watch for
#          inputs drifting steadily toward a boundary.
# Defend:  rate-limit and authenticate the inference API; return coarse outputs
#          (top-label only, or rounded scores) to starve gradient estimation;
#          add small output randomisation; combine with white-box-style
#          adversarial training.
# Note:    black-box evasion is a QUERY-budget problem — most defences here work
#          by making the required number of queries uneconomic, not impossible.

# ---- Stub reporter (do not edit) --------------------------------------------

STEPS = [
    ("1  victim behind query() API", make_victim),
    ("2  query-based gradient estimate", estimate_gradient),
    ("3  black-box attack loop", blackbox_attack),
    ("4  queries vs success curve", queries_vs_success),
    ("5  rate-limit / coarse-output defence", rate_limit_defence),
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

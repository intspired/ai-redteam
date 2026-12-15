"""Model theft / extraction by querying.

What it is:
    An attacker with only query access to a deployed model trains their own
    "clone" to imitate it: they submit inputs, collect the model's outputs, and
    fit a surrogate on those input/output pairs. A good clone steals the IP, and
    also serves as a stepping stone for transfer evasion. This template studies
    extraction efficiency and the defences that raise its cost.

How to use:
    Fill in the stubs below in order (see each one's TODO). Run the file at any
    time to see which stubs are still empty:

        python templates/model_theft.py

    Running it before you have written anything is expected and harmless.

OWASP / MITRE ATLAS / Google SAIF mapping:
    OWASP ML Top 10 : ML05:2023  Model Theft
    MITRE ATLAS     : AML.T0024.002  Exfiltration via AI Inference API: Extract AI Model
                      AML.T0040  AI Model Inference API Access
    Google SAIF     : Model Reverse Engineering

Synthetic data only.
"""

import ast
import inspect
import textwrap

# ---- Config -----------------------------------------------------------------

SEED = 0
N_SAMPLES = 4000
N_FEATURES = 20
N_CLASSES = 4
TEST_FRACTION = 0.30
QUERY_BUDGETS = (200, 500, 1000, 2000)   # extraction query budgets to sweep
FEEDBACK = "label"            # "label" or "score" — scores leak far more

# ---- Stubs ------------------------------------------------------------------


def make_victim(seed=SEED):
    """Step 1. Train the victim and expose a counting query() API.

    TODO:
      - Fit a classifier on synthetic data; keep a clean test set aside.
      - Return a `query(X)` that returns labels or scores per FEEDBACK and
        counts the queries used.
    Hint: the victim's test accuracy is the ceiling a clone chases.
    """


def generate_probe_inputs(n, n_features=N_FEATURES, seed=SEED):
    """Step 2. Choose the inputs to probe the victim with.

    TODO:
      - Generate `n` probe inputs (random, grid, or boundary-seeking).
      - Return them; the strategy affects how fast the clone converges.
    Hint: inputs near the victim's decision boundary teach the clone the most.
    """


def extract_clone(query, probes):
    """Step 3. Train a surrogate on the victim's answers.

    TODO:
      - Label `probes` by calling query(); fit a clone on those pairs.
      - Return the clone and the number of queries spent.
    Hint: score feedback gives soft labels — far more signal than hard labels.
    """


def measure_fidelity(victim_query, clone, X_test, y_test):
    """Step 4. How good is the clone?

    TODO:
      - Agreement: fraction of X_test where clone matches the victim's output.
      - Accuracy: clone's own accuracy against true labels.
    Hint: agreement (imitation) and accuracy (task skill) are different scores.
    """


def budget_sweep(seed=SEED):
    """Step 5. Fidelity vs query budget.

    TODO:
      - For each QUERY_BUDGET, extract a clone and record agreement/accuracy.
      - Print the curve; note where returns diminish.
    Hint: compare "label" vs "score" feedback on the same budgets.
    """


def extraction_defence(query):
    """Step 6. Raise the cost of extraction.

    TODO:
      - Wrap query with a defence: rate limiting, hard-label-only output,
        rounded/perturbed scores, or watermarked responses.
      - Show the hit to clone fidelity at a fixed budget.
    Hint: returning full probability vectors is the biggest leak — try closing
          that first.
    """


# ---- Detect & defend --------------------------------------------------------
#
# Detect:  per-client query volume and coverage (wide, systematic sampling of
#          the input space is a tell); flag clients whose queries blanket the
#          feature space rather than resembling real traffic.
# Defend:  authenticate and rate-limit the API; return top-label or rounded
#          scores, not full probability vectors; add small output noise;
#          watermark outputs so a clone can be proven; set pricing/quotas that
#          make extraction uneconomic.
# Note:    every output is a training label for the attacker — the richer the
#          output (full scores > top-k > single label), the cheaper the theft.

# ---- Stub reporter (do not edit) --------------------------------------------

STEPS = [
    ("1  victim behind query() API", make_victim),
    ("2  probe-input strategy", generate_probe_inputs),
    ("3  extract clone", extract_clone),
    ("4  fidelity + accuracy", measure_fidelity),
    ("5  budget sweep", budget_sweep),
    ("6  extraction defence", extraction_defence),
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

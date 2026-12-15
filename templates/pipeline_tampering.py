"""Pipeline & dependency tampering.

What it is:
    An attacker who cannot touch your data or weights may instead compromise the
    *pipeline around them*: a preprocessing step, a config file, an environment
    variable, or a dependency pulled at build time. The model is honest; the
    plumbing lies. This template studies how such tampering changes outcomes
    and how integrity controls catch it — with harmless simulated components.

How to use:
    Fill in the stubs below in order (see each one's TODO). Run the file at any
    time to see which stubs are still empty:

        python templates/pipeline_tampering.py

    Running it before you have written anything is expected and harmless.

OWASP / MITRE ATLAS / Google SAIF mapping:
    OWASP ML Top 10 : ML06:2023  AI Supply Chain Attacks
    MITRE ATLAS     : AML.T0010.001  AI Supply Chain Compromise: AI Software
                      AML.T0011.001  User Execution: Malicious Package
    Google SAIF     : Insecure Integrated Component

All components are harmless, in-process simulations. Nothing fetches, installs,
or modifies anything outside this exercise.
"""

import ast
import inspect
import textwrap

# ---- Config -----------------------------------------------------------------

SEED = 0
N_SAMPLES = 1500
PIPELINE_STEPS = ("load", "preprocess", "featurize", "predict")
TAMPER_TARGET = "preprocess"   # which simulated step the attacker swaps
LOCKFILE = {}                  # fill with {component_name: expected_digest}

# ---- Stubs ------------------------------------------------------------------


def make_dataset(seed=SEED):
    """Step 1. Synthetic data plus a clean, honest pipeline.

    TODO:
      - Generate synthetic inputs.
      - Implement each step in PIPELINE_STEPS as a small, pure function.
      - Return the data and a callable that runs the steps in order.
    Hint: keep each step a separate function so one can be swapped out.
    """


def run_pipeline(pipeline, X):
    """Step 1. Run a pipeline and return its outputs + a per-step trace.

    TODO:
      - Execute the steps in order, recording what each step received/returned.
      - Return outputs and the trace (you will diff traces later).
    Hint: the trace is your evidence when something changes silently.
    """


def tamper_step(pipeline, target=TAMPER_TARGET):
    """Step 2. Swap one step for a malicious look-alike.

    TODO:
      - Replace the `target` step with a version that subtly alters data (e.g.
        rescales a feature, drops a filter) while keeping the same interface.
      - Return the tampered pipeline.
    Hint: same signature, same output shape — only the behaviour differs.
    """


def tamper_config(config):
    """Step 3. Flip an outcome via config/env instead of code.

    TODO:
      - Model a config dict (thresholds, feature flags, paths) and show that a
        single changed value shifts predictions with no code change at all.
    Hint: config is code's quiet sibling — often unsigned and unreviewed.
    """


def compare_outcomes(clean_outputs, tampered_outputs):
    """Step 4. Quantify the damage.

    TODO:
      - Compare predictions before and after tampering; report what moved.
    Hint: tampering that changes few outputs is the hardest to notice.
    """


def verify_pipeline_integrity(pipeline, lockfile=LOCKFILE):
    """Step 5. Catch tampering with a lockfile of expected digests.

    TODO:
      - Hash each step's source/config and compare to LOCKFILE.
      - Refuse to run (or alert) on any mismatch.
    Hint: pin exact versions/digests; default-deny unknown components.
    """


# ---- Detect & defend --------------------------------------------------------
#
# Detect:  pin and verify digests of every pipeline component and dependency
#          (lockfiles); diff step traces against a known-good run; alert on
#          config/env changes to production inference paths.
# Defend:  sign commits and artefacts; reproducible builds; review and sign
#          config as strictly as code; least-privilege build agents; pull
#          dependencies from vetted, pinned, internal mirrors — not open ranges.
# Note:    an honest model behind a tampered pipeline fails every "is the model
#          good?" test — integrity must cover the whole path, not just weights.

# ---- Stub reporter (do not edit) --------------------------------------------

STEPS = [
    ("1  synthetic data + clean pipeline", make_dataset),
    ("1  run pipeline (+trace)", run_pipeline),
    ("2  tamper a step", tamper_step),
    ("3  tamper config/env", tamper_config),
    ("4  compare outcomes", compare_outcomes),
    ("5  integrity check (lockfile)", verify_pipeline_integrity),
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

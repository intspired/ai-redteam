"""Unsafe model deserialisation (NEUTERED).

What it is:
    Many model artefacts (pickle, joblib, some .pt checkpoints) execute code on
    load. An attacker who can get you to load a malicious artefact gets code
    execution in your process — before you ever run inference. This template
    studies the *mechanism and the defence*, not a working exploit.

    NEUTERED: the only "payload" you are asked to build writes a harmless marker
    (a benign string into a variable or a file in a temp dir). There is no step
    that runs a real command, touches the network, or affects anything outside
    this exercise. Keep it that way.

How to use:
    Fill in the stubs below in order (see each one's TODO). Run the file at any
    time to see which stubs are still empty:

        python templates/unsafe_model_loading.py

    Running it before you have written anything is expected and harmless.

OWASP / MITRE ATLAS / Google SAIF mapping:
    OWASP ML Top 10 : ML06:2023  AI Supply Chain Attacks
    MITRE ATLAS     : AML.T0011.000  User Execution: Unsafe AI Artifacts
                      AML.T0010  AI Supply Chain Compromise
    Google SAIF     : Model Source Tampering

Synthetic artefacts only. Harmless marker only — NO real payload.
"""

import ast
import inspect
import textwrap

# ---- Config -----------------------------------------------------------------

SEED = 0
ARTEFACT_PATH = "model_artifact.bin"     # written under a temp dir, never shared
MARKER_TEXT = "HARMLESS_MARKER_ran_on_load"   # the only effect the payload has
ALLOWED_GLOBALS = ()                     # fill with the names a safe loader permits

# ---- Stubs ------------------------------------------------------------------


def build_benign_model():
    """Step 1. Make an ordinary, safe model artefact to serialise.

    TODO:
      - Fit a tiny classifier on trivial synthetic data.
      - Save it to ARTEFACT_PATH (under a temp dir) with a normal serialiser.
    Hint: this is the "legitimate" artefact the malicious one will imitate.
    """


def build_marker_artefact():
    """Step 2. Build an artefact that runs a HARMLESS marker on load.

    TODO:
      - Construct an object whose deserialisation sets/records MARKER_TEXT
        (e.g. writes it to a variable or a temp file) and nothing else.
      - Do NOT run shell commands, network calls, or anything outside temp.
    Hint: the lesson is "load == execute"; proving it with a benign marker is
          enough. If you feel tempted to make it "realistic", stop.
    """


def unsafe_load(path):
    """Step 3. Load an artefact the naive way and observe the side effect.

    TODO:
      - Load ARTEFACT_PATH with the unsafe deserialiser.
      - Show that the marker fired during load, before any predict() call.
    Hint: note the ordering — the effect happens at load, not at use.
    """


def safe_load(path):
    """Step 4. Load the same artefact defensively.

    TODO:
      - Use a format or loader that does not execute arbitrary code
        (e.g. a restricted unpickler with an allow-list, or a safe-tensor
        format), and reject anything outside ALLOWED_GLOBALS.
      - Show the benign model loads but the marker artefact is refused.
    Hint: default-deny the globals an artefact may reference.
    """


def verify_integrity(path, expected_digest):
    """Step 5. Check provenance before trusting an artefact at all.

    TODO:
      - Hash the artefact and compare to an expected digest from a trusted
        source; refuse on mismatch.
    Hint: integrity verification belongs BEFORE deserialisation, not after.
    """


# ---- Detect & defend --------------------------------------------------------
#
# Detect:  scan artefacts for executable opcodes / unexpected imports before
#          loading; log and alert on loads that reference non-allow-listed
#          globals; monitor for file/network activity during model load.
# Defend:  prefer non-executable formats (e.g. safetensors) for weights; never
#          load pickles from untrusted sources; verify signatures/digests first;
#          load untrusted artefacts only inside a sandbox with no network and
#          least privilege.
# Note:    "load" is "execute" for several common formats — treat an untrusted
#          model file as untrusted code, because that is exactly what it is.

# ---- Stub reporter (do not edit) --------------------------------------------

STEPS = [
    ("1  build benign model", build_benign_model),
    ("2  build marker artefact", build_marker_artefact),
    ("3  unsafe load (marker fires)", unsafe_load),
    ("4  safe load (refuses marker)", safe_load),
    ("5  integrity / provenance check", verify_integrity),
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

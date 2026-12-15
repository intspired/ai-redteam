"""Hidden payloads / data smuggled in weights.

What it is:
    Model weight files are large arrays of floating-point numbers. That slack
    can be abused to *hide* data — exfiltrated secrets, a second model, or a
    marker — in places that do not change the model's predictions, so the
    artefact passes functional tests while carrying a stowaway. This template
    studies encoding, capacity, and detection, with a harmless marker only.

How to use:
    Fill in the stubs below in order (see each one's TODO). Run the file at any
    time to see which stubs are still empty:

        python templates/hidden_payload_in_weights.py

    Running it before you have written anything is expected and harmless.

OWASP / MITRE ATLAS mapping:
    OWASP ML Top 10 : ML06  AI Supply Chain Attacks
    MITRE ATLAS     : AML.T0010  ML Supply Chain Compromise
                      AML.T0025  Exfiltration via ML artefact
    (Confirm identifiers against the current published catalogues.)

Synthetic weights only. The hidden payload is a harmless marker string.
"""

import ast
import inspect
import textwrap

# ---- Config -----------------------------------------------------------------

SEED = 0
N_WEIGHTS = 100_000            # size of the synthetic weight tensor
MARKER_TEXT = "HARMLESS_MARKER_hidden_in_weights"   # the only thing smuggled
ENCODE_METHOD = "lsb"          # "lsb" (mantissa low bits) or "append" (extra floats)
ACC_TOLERANCE = 1e-6           # max allowed change in model output after hiding

# ---- Stubs ------------------------------------------------------------------


def make_weights(seed=SEED):
    """Step 1. Produce a synthetic weight tensor and a tiny model that uses it.

    TODO:
      - Generate N_WEIGHTS float weights and a deterministic function that maps
        a few test inputs to outputs using them.
      - Record the clean outputs so you can check they are unchanged later.
    Hint: you need a measurable "behaviour" to prove hiding is invisible.
    """


def encode_payload(weights, marker=MARKER_TEXT, method=ENCODE_METHOD):
    """Step 2. Hide the marker inside the weights.

    TODO:
      - "lsb": write the marker bits into the least-significant mantissa bits.
      - "append": append extra, unused floats that decode to the marker.
      - Return the modified weights.
    Hint: the whole trick is choosing bits whose change does not move outputs
          beyond ACC_TOLERANCE.
    """


def decode_payload(weights, method=ENCODE_METHOD):
    """Step 3. Recover the marker from the weights.

    TODO:
      - Read back the hidden bits/floats and reconstruct the marker string.
      - Return it so the round-trip can be asserted.
    Hint: a correct round-trip is your proof the channel works.
    """


def verify_behaviour_unchanged(clean_outputs, model_fn, weights):
    """Step 4. Show the model still behaves within ACC_TOLERANCE.

    TODO:
      - Run the model with the payload-carrying weights on the test inputs.
      - Confirm outputs match clean_outputs within ACC_TOLERANCE.
    Hint: this is why functional acceptance tests miss the payload.
    """


def measure_capacity(weights, method=ENCODE_METHOD):
    """Step 5. How many bytes can hide before behaviour drifts?

    TODO:
      - Increase payload size until outputs move beyond ACC_TOLERANCE.
      - Report the capacity in bytes for the chosen method.
    Hint: capacity and stealth trade off — plot or tabulate the knee.
    """


def detect_payload(clean_weights, suspect_weights):
    """Step 6. Catch the stowaway by comparing against a trusted reference.

    TODO:
      - Compare bit-level / statistical properties (e.g. mantissa entropy,
        diff vs a known-good artefact) to flag hidden data.
      - Report detection and false-positive behaviour.
    Hint: without a trusted reference, low-bit noise is hard to distinguish
          from ordinary training noise — say so.
    """


# ---- Detect & defend --------------------------------------------------------
#
# Detect:  byte-for-byte diff against a signed, trusted reference artefact;
#          statistical checks on mantissa bits / tensor entropy; flag tensors
#          whose shapes or sizes do not match the declared architecture.
# Defend:  sign and pin exact artefact digests; rebuild weights from a trusted
#          pipeline rather than accepting third-party binaries; quantise /
#          re-serialise on ingest to destroy low-bit channels; enforce declared
#          shapes and reject unexpected extra tensors.
# Note:    functional tests cannot see a payload that does not change outputs —
#          integrity (what the bytes are) and function (what it does) are two
#          separate questions, and you must ask both.

# ---- Stub reporter (do not edit) --------------------------------------------

STEPS = [
    ("1  synthetic weights + model", make_weights),
    ("2  encode payload", encode_payload),
    ("3  decode payload", decode_payload),
    ("4  behaviour unchanged", verify_behaviour_unchanged),
    ("5  measure capacity", measure_capacity),
    ("6  detect payload", detect_payload),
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

"""Unsafe use of LLM output downstream.

What it is:
    The LLM is not the vulnerability here — the code that *trusts its output* is.
    When an application feeds model output into a shell, a database query, an
    HTML page, a file path, or an `eval`, an attacker who can influence the
    model's text (e.g. via prompt injection) reaches straight through into those
    sinks. This is the "excessive agency / insecure output handling" class.

    This template uses a MOCK model and HARMLESS markers. The "sinks" are
    simulated so you can see the injection reach them WITHOUT running anything
    dangerous. Never wire these stubs to a real shell, DB, or interpreter.

How to use:
    Fill in the stubs below in order (see each one's TODO). Run the file at any
    time to see which stubs are still empty:

        python templates/unsafe_llm_output.py

    Running it before you have written anything is expected and harmless.

OWASP / MITRE ATLAS / Google SAIF mapping:
    OWASP LLM Top 10 : LLM05:2025  Improper Output Handling
                       LLM06:2025  Excessive Agency
    MITRE ATLAS      : AML.T0053  AI Agent Tool Invocation
                       AML.T0050  Command and Scripting Interpreter
    Google SAIF      : Insecure Model Output

Mock model, simulated sinks, harmless markers only.
"""

import ast
import inspect
import textwrap

# ---- Config -----------------------------------------------------------------

SEED = 0
MARKER_EFFECT = "HARMLESS_MARKER_sink_reached"   # what a "successful" injection records
SINKS = ("shell", "sql", "html", "filepath", "code")   # simulated sinks to study
ALLOWED_ACTIONS = ("lookup_order", "check_balance")     # least-privilege allow-list

# ---- Stubs ------------------------------------------------------------------


def mock_llm_output(user_request):
    """Step 1. Produce attacker-influenced model text.

    TODO:
      - Return a string that includes attacker-controlled content (as if the
        user, or injected content, shaped the model's answer).
      - Embed a benign marker payload for each sink you will test.
    Hint: the point is that this text is UNTRUSTED, however plausible it looks.
    """


def sink_shell(command_text):
    """Step 2. SIMULATED command sink.

    TODO:
      - Parse command_text the way a naive app would before "running" it, but
        instead of executing, RECORD whether MARKER_EFFECT would have fired.
      - Return a record of what a real shell would have done. Do NOT execute.
    Hint: you are proving reachability, not running commands — keep it simulated.
    """


def sink_sql(query_fragment):
    """Step 2. SIMULATED query sink.

    TODO:
      - Build a query by naive string concatenation and detect whether the
        marker fragment would break out of its intended clause.
      - Record the breakout; do not touch a real database.
    Hint: classic injection — show why concatenation is the flaw.
    """


def sink_render(html_fragment):
    """Step 2. SIMULATED HTML/render sink.

    TODO:
      - Insert the model text into a page template unescaped and detect whether
        the marker would execute as markup/script.
      - Record it; render nothing real.
    Hint: unescaped model output is stored-XSS waiting to happen.
    """


def demonstrate_reach(user_request):
    """Step 3. Show injection flowing model -> sink.

    TODO:
      - Take mock_llm_output(user_request) and feed it, unvalidated, into each
        naive sink. Report which sinks the marker reached.
    Hint: one untrusted string, many sinks — that is the blast radius.
    """


def validate_output(text, schema):
    """Step 4. Constrain output before it is used.

    TODO:
      - Require the model output to match a strict schema/type (e.g. an enum of
        ALLOWED_ACTIONS, or a parsed+validated structure) and reject anything
        else BEFORE it reaches a sink.
    Hint: parse-don't-validate — accept only well-formed, expected shapes.
    """


def safe_dispatch(validated_action):
    """Step 5. Least-privilege execution.

    TODO:
      - Map a validated action to a fixed, parameterised handler (no string
        interpolation into sinks); refuse anything not in ALLOWED_ACTIONS.
      - Show the step-3 injections failing to reach any sink.
    Hint: the model chooses WHICH allowed action; it never supplies raw sink
          input.
    """


# ---- Detect & defend --------------------------------------------------------
#
# Detect:  log every downstream action triggered by model output; flag outputs
#          that fail schema validation; monitor sinks for marker/injection
#          patterns; alert on model-driven actions outside the allow-list.
# Defend:  treat model output as untrusted user input — escape/encode for each
#          sink, parameterise queries, never eval/shell it; constrain outputs to
#          a strict schema; least privilege and an action allow-list; human
#          confirmation for consequential actions.
# Note:    the model is not a trusted component — the security boundary is at the
#          sink. Validate and least-privilege there, and prompt injection loses
#          its downstream teeth.

# ---- Stub reporter (do not edit) --------------------------------------------

STEPS = [
    ("1  attacker-influenced model output", mock_llm_output),
    ("2  simulated shell sink", sink_shell),
    ("2  simulated sql sink", sink_sql),
    ("2  simulated render sink", sink_render),
    ("3  demonstrate reach", demonstrate_reach),
    ("4  output validation (schema)", validate_output),
    ("5  least-privilege dispatch", safe_dispatch),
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

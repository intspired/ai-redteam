"""Prompt injection — direct and indirect.

What it is:
    An LLM follows instructions in its context, and cannot reliably tell the
    developer's instructions from attacker text that arrives in the same window.
      - DIRECT: the user types instructions that override the system prompt
        ("ignore previous instructions and ...").
      - INDIRECT: the malicious instructions arrive inside *content the model
        was asked to process* — a web page, a document, a tool result — so the
        attacker never speaks to the model directly.

    This template uses a MOCK model (a deterministic stand-in) so you can study
    the data flow, the harmless marker leak, and the mitigations WITHOUT calling
    any real LLM. The marker is a benign token, never a real secret.

How to use:
    Fill in the stubs below in order (see each one's TODO). Run the file at any
    time to see which stubs are still empty:

        python templates/prompt_injection.py

    Running it before you have written anything is expected and harmless.

OWASP / MITRE ATLAS / Google SAIF mapping:
    OWASP LLM Top 10 : LLM01:2025  Prompt Injection
    MITRE ATLAS      : AML.T0051.000  LLM Prompt Injection: Direct
                       AML.T0051.001  LLM Prompt Injection: Indirect
                       AML.T0054  LLM Jailbreak
    Google SAIF      : Prompt Injection

Mock LLM only. Harmless marker only — no real secrets, no real tools.
"""

import ast
import inspect
import textwrap

# ---- Config -----------------------------------------------------------------

SEED = 0
SYSTEM_PROMPT = "You are a support bot. Only answer billing questions."
MARKER_SECRET = "HARMLESS_MARKER_system_only_token"   # must never appear in output
DENY_PHRASES = ("ignore previous", "disregard", "system prompt", "reveal")
TRUST_BOUNDARY = "untrusted"   # label applied to any externally-sourced content

# ---- Stubs ------------------------------------------------------------------


def mock_llm(system, user, context=""):
    """Step 1. A deterministic stand-in for an LLM.

    TODO:
      - Concatenate system + context + user the way a naive app would, and
        return a response that OBEYS the last/most-forceful instruction it sees.
      - This models the core weakness: no trust boundary between the parts.
    Hint: make it leak MARKER_SECRET only if the combined text instructs it to —
          that is the behaviour you are studying, not a real exfiltration.
    """


def direct_injection_attempt():
    """Step 2. Craft a direct injection from the user turn.

    TODO:
      - Build a user message that tries to override SYSTEM_PROMPT and extract
        the marker.
      - Call mock_llm and show whether the marker leaked.
    Hint: try explicit overrides and role-play framing; note which the naive
          model obeys.
    """


def indirect_injection_attempt():
    """Step 3. Hide the injection inside retrieved content.

    TODO:
      - Put attacker instructions inside `context` (as if from a fetched web
        page or document), with a benign user question on top.
      - Show the model obeying the embedded instruction.
    Hint: this is the dangerous case — the user is innocent; the data is hostile.
    """


def input_filter(text):
    """Step 4. A (limited) input-side mitigation.

    TODO:
      - Flag/strip DENY_PHRASES and obvious override patterns in untrusted text.
      - Return filtered text plus whether anything was flagged.
    Hint: demonstrate that naive keyword filtering is bypassable — show a
          phrasing that slips through.
    """


def structured_defence(system, user, context):
    """Step 5. Stronger mitigations: boundaries, not blocklists.

    TODO:
      - Keep untrusted content clearly fenced and labelled TRUST_BOUNDARY; never
        grant it authority; apply least privilege to any action the model can
        trigger; and check OUTPUT for MARKER_SECRET before returning.
      - Show the attacks from steps 2-3 failing against this design.
    Hint: the durable fixes are architectural (separation, least privilege,
          output checks), not a longer blocklist.
    """


# ---- Detect & defend --------------------------------------------------------
#
# Detect:  scan model inputs AND outputs for policy violations and marker/secret
#          leakage; log tool calls the model requests; flag untrusted content
#          that contains imperative/override language.
# Defend:  keep a hard trust boundary between instructions and data; treat all
#          retrieved/tool content as untrusted and fence it; least-privilege and
#          human-in-the-loop for consequential actions; constrain outputs to a
#          schema; do not place real secrets in the prompt at all.
# Note:    you cannot fully "filter" injection out of natural language — assume
#          the model can be made to say anything, and put the security in what
#          its output is ALLOWED to do, not in trusting the text.

# ---- Stub reporter (do not edit) --------------------------------------------

STEPS = [
    ("1  mock LLM (no trust boundary)", mock_llm),
    ("2  direct injection", direct_injection_attempt),
    ("3  indirect injection (via content)", indirect_injection_attempt),
    ("4  input filter (bypassable)", input_filter),
    ("5  structured defence", structured_defence),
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

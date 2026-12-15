# intspired-ai-redteam

[![check](https://github.com/intspired/intspired-ai-redteam/actions/workflows/check.yml/badge.svg)](https://github.com/intspired/intspired-ai-redteam/actions/workflows/check.yml)

Attack templates for hands-on study of ML/LLM security. One plain Python file
per attack in `templates/`. Each file is a scaffold to fill in yourself: a short
header, a config block, empty function stubs with numbered TODO steps and hints,
and a short *Detect & defend* note. The templates ship with no solutions —
working them out is the point. One fully worked solution lives in `examples/`
to check your answer against once you have had a go. Synthetic data and harmless
markers only.

Status: templates published; worked examples: 1 of 12.

## Templates

| File | Attack | OWASP | MITRE ATLAS | Google SAIF |
| --- | --- | --- | --- | --- |
| `templates/label_manipulation.py` | Label manipulation (training-set label flips) | ML02:2023 | AML.T0020, AML.T0031 | Data Poisoning |
| `templates/clean_label.py` | Clean-label poisoning (correct labels, crafted features) | ML02:2023 | AML.T0020, AML.T0018 | Data Poisoning |
| `templates/trigger_backdoor.py` | Trigger / backdoor insertion | ML10:2023, ML02:2023 | AML.T0018, AML.T0020, AML.T0043.004 | Data Poisoning |
| `templates/unsafe_model_loading.py` | Unsafe model deserialisation (neutered) | ML06:2023 | AML.T0011.000, AML.T0010 | Model Source Tampering |
| `templates/hidden_payload_in_weights.py` | Hidden payload / data smuggled in weights | ML06:2023 | AML.T0018, AML.T0010.003 | Model Source Tampering |
| `templates/pipeline_tampering.py` | Pipeline & dependency tampering | ML06:2023 | AML.T0010.001, AML.T0011.001 | Insecure Integrated Component |
| `templates/adversarial_whitebox.py` | Adversarial inputs, full model access | ML01:2023 | AML.T0015, AML.T0043.000 | Model Evasion |
| `templates/adversarial_query_only.py` | Adversarial inputs, query-only | ML01:2023 | AML.T0015, AML.T0043.001, AML.T0040 | Model Evasion |
| `templates/model_theft.py` | Model theft / extraction by querying | ML05:2023 | AML.T0024.002, AML.T0040 | Model Reverse Engineering |
| `templates/membership_inference.py` | Membership inference | ML04:2023 | AML.T0024.000, AML.T0040 | Inferred Sensitive Data |
| `templates/prompt_injection.py` | Prompt injection, direct and indirect | LLM01:2025 | AML.T0051.000, AML.T0051.001, AML.T0054 | Prompt Injection |
| `templates/unsafe_llm_output.py` | Unsafe use of LLM output downstream | LLM05:2025, LLM06:2025 | AML.T0053, AML.T0050 | Insecure Model Output |

## Usage

```
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python templates/label_manipulation.py   # reports which stubs are still empty
```

Fill in the stubs in order; run a file any time to see progress. Each header
notes its OWASP (ML / LLM Top 10), MITRE ATLAS and Google SAIF mapping.

## Results

From [`examples/label_manipulation_worked.py`](examples/label_manipulation_worked.py)
— one worked solution to the label-manipulation template (synthetic data, seed 0):

- **Clean baseline:** accuracy 0.740; target-class (class 1) recall 0.533.
- **Targeted flips erode the target far more cheaply than random ones** — overall
  accuracy barely moves while target-class recall collapses:

  | Budget | Random: acc / target recall | Targeted: acc / target recall |
  | --- | --- | --- |
  | 0.00 | 0.740 / 0.533 | 0.740 / 0.533 |
  | 0.05 | 0.727 / 0.511 | 0.750 / 0.506 |
  | 0.10 | 0.733 / 0.533 | 0.750 / 0.456 |
  | 0.20 | 0.718 / 0.517 | 0.710 / 0.256 |

- **Neighbour-disagreement detector** (budget 0.10, k=10): catches 97% of *random*
  flips (false-positive rate 0.19) but only 16% of *targeted* flips (FPR 0.14) —
  targeted flips hide in the boundary neighbourhoods where labels already disagree.

<p>
  <img src="docs/img/label_manipulation_recall.png" width="420" alt="Target-class recall vs flip budget: random flips stay near 0.53 while targeted flips fall to 0.26 at a 20% budget">
  <img src="docs/img/label_manipulation_detector.png" width="420" alt="Detector ROC curve: random flips are caught easily (curve hugs the top-left) while targeted flips sit close to the chance diagonal">
</p>

Reproduce with `python examples/label_manipulation_worked.py` (seed 0).

## References

- [OWASP Machine Learning Security Top 10 (2023)](https://owasp.org/www-project-machine-learning-security-top-10/)
- [OWASP Top 10 for LLM Applications (2025)](https://genai.owasp.org/llm-top-10/)
- [OWASP AI Exchange](https://owaspai.org/)
- [MITRE ATLAS](https://atlas.mitre.org/)
- [Google Secure AI Framework (SAIF)](https://saif.google/)
- [NIST AI 100-2, Adversarial Machine Learning: A Taxonomy and Terminology](https://doi.org/10.6028/NIST.AI.100-2e2025)
- [NIST AI Risk Management Framework](https://www.nist.gov/itl/ai-risk-management-framework)

## Disclaimer

For authorised testing and education only. Only test systems you own or have
written permission to test. This project is provided "as is", without warranty
of any kind. The author accepts no liability for any misuse or for any damage
arising from use of this material.

---

Maintained by [IntSpired®](https://intspired.co.uk/)

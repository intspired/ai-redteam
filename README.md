# intspired-ai-redteam

Attack templates for hands-on study of ML/LLM security. One plain Python file
per attack in `templates/`. Each file is a scaffold to fill in yourself: a short
header, a config block, empty function stubs with numbered TODO steps and hints,
and a short *Detect & defend* note. No solutions are included — working them out
is the point. Synthetic data and harmless markers only.

Status: templates published; worked examples in progress.

## Templates

| File | Attack |
| --- | --- |
| `templates/label_manipulation.py` | Label manipulation (training-set label flips) |
| `templates/clean_label.py` | Clean-label poisoning (correct labels, crafted features) |
| `templates/trigger_backdoor.py` | Trigger / backdoor insertion |
| `templates/unsafe_model_loading.py` | Unsafe model deserialisation (neutered) |
| `templates/hidden_payload_in_weights.py` | Hidden payload / data smuggled in weights |
| `templates/pipeline_tampering.py` | Pipeline & dependency tampering |
| `templates/adversarial_whitebox.py` | Adversarial inputs, full model access |
| `templates/adversarial_query_only.py` | Adversarial inputs, query-only |
| `templates/model_theft.py` | Model theft / extraction by querying |
| `templates/membership_inference.py` | Membership inference |
| `templates/prompt_injection.py` | Prompt injection, direct and indirect |
| `templates/unsafe_llm_output.py` | Unsafe use of LLM output downstream |

## Usage

```
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

python templates/label_manipulation.py   # reports which stubs are still empty
```

Fill in the stubs in order; run a file any time to see progress. Each header
notes its OWASP (ML / LLM Top 10), MITRE ATLAS and Google SAIF mapping.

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

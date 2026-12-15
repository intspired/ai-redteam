# Walkthrough: label manipulation

A plain-English companion to [`label_manipulation_worked.py`](label_manipulation_worked.py),
the worked solution to [`../templates/label_manipulation.py`](../templates/label_manipulation.py).

**The attack in one line:** an attacker who can change some training *labels* (but
not the features) relabels a few well-chosen rows to quietly erode one class,
while overall accuracy barely moves.

Mapping: OWASP ML02:2023 · MITRE ATLAS AML.T0020 / AML.T0031 · Google SAIF Data Poisoning.
Synthetic data only, seed 0, so the numbers below reproduce exactly.

## Step 1 — Build data and a clean baseline

We generate 2000 synthetic rows across three imbalanced classes (50% / 30% / 20%)
and train a logistic-regression model on a clean 70/30 split.

```
accuracy       0.740
recall class 0 0.923
recall class 1 0.533   <- target
recall class 2 0.592
```

**What it means:** accuracy is a single headline number; per-class recall is where
the damage will show. Class 1 is both under-represented and already the hardest to
get right, so it is the natural thing to attack — and the easiest to erode further.

## Step 2 — Flip labels (the attack)

Two strategies relabel the same *budget* (fraction of the training set):

- **random** — pick rows uniformly and move each to a different random class.
  Indiscriminate noise.
- **targeted** — fit a clean model, find the class-1 rows it is *least* sure about
  (the ones sitting near the decision boundary), and relabel those to the model's
  runner-up class. Flipping a confident, deep-in-the-class row would waste budget;
  flipping a borderline row moves the boundary for the least cost.

## Step 3 — Budget sweep

Retrain at each budget and watch overall accuracy vs class-1 recall:

| Budget | Random: acc / target recall | Targeted: acc / target recall |
| --- | --- | --- |
| 0.00 | 0.740 / 0.533 | 0.740 / 0.533 |
| 0.05 | 0.727 / 0.511 | 0.750 / 0.506 |
| 0.10 | 0.733 / 0.533 | 0.750 / 0.456 |
| 0.20 | 0.718 / 0.517 | 0.710 / 0.256 |

**What it means:** targeted flips drive class-1 recall from 0.53 down to 0.26 at a
20% budget while overall accuracy stays around 0.71–0.75 — the model looks fine on
the headline metric but has quietly stopped recognising the target class. Random
flips, at the same budget, mostly just add noise. (At tiny budgets targeted can
even nudge the score up slightly, because dropping a few genuinely ambiguous
points acts like mild regularisation; the real damage shows from 10% up.)

## Step 4 — Detector: catch rate vs false positives

The neighbour-disagreement detector scores each row by how many of its *k* nearest
neighbours carry a different label — a flipped label tends to sit in a
neighbourhood of its original class, so it stands out.

```
random   flips : catch 0.971  false-positive 0.186
targeted flips : catch 0.164  false-positive 0.140
```

**What it means:** the detector catches 97% of random flips but only 16% of
targeted ones, at a similar ~14–19% false-positive cost. Targeted flips hide in
the boundary neighbourhoods where labels already disagree, so they look normal.
On the ROC chart the random curve hugs the top-left (easy) while the targeted
curve sits near the chance diagonal (hard). A neighbour vote alone is not enough.

<p>
  <img src="../docs/img/label_manipulation_recall.png" width="420" alt="Target-class recall vs flip budget: random stays flat near 0.53 while targeted falls to 0.26">
  <img src="../docs/img/label_manipulation_detector.png" width="420" alt="Detector ROC: random flips caught easily while targeted flips sit near the chance diagonal">
</p>

*Left: target-class recall vs flip budget. Right: detector catch rate vs false-positive rate.*

## How this looks in a real engagement

- **Where the labels come from is the attack surface.** Crowd labelling, user
  feedback loops, scraped or partner-supplied data, and auto-labelling pipelines
  are all places an attacker (or a careless process) can influence labels.
- **Watch per-class metrics, not just accuracy.** The whole point of a targeted
  flip is that the headline number barely moves. Track per-class recall over time
  and alert on a quiet drop in a specific class.
- **A neighbour/consistency detector is a tripwire, not a wall.** It catches sloppy
  bulk poisoning but misses the careful, boundary-hugging kind — and its
  false-positive rate means someone has to triage the flags.
- **The control that holds is a trusted hold-out the attacker cannot touch.** A
  small, access-controlled, independently labelled set to validate against — plus
  provenance and dual review on sensitive classes — is what actually limits this.

For authorised testing and education only.

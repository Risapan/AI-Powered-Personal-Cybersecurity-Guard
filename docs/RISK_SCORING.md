# Friday: Risk Scoring

How a list of signals becomes a result. The code is in [`engine/src/friday_engine/risk/`](../engine/src/friday_engine/risk/), and it's small enough to redo by hand.

## The score

Each signal has a weight between 0 and 1. They're combined as independent chances:

```text
score = 1 - (1 - w1) × (1 - w2) × ...
```

More evidence always raises the score, and it never goes past 1. `https://pаypal.com/` with a Cyrillic "а" gets 0.2, 0.7 and 0.6, so `1 - 0.8 × 0.3 × 0.4 = 0.904`.

## Verdict and severity

| Score | Verdict | Severity |
|---|---|---|
| Below 0.4 | `not_detected` | `none`. Any signals are still listed, with a note that they're minor |
| 0.4 to 0.54 | `suspicious` | `low` |
| 0.55 to 0.74 | `suspicious` | `medium` |
| 0.75 and up | `suspicious` | `high` |

An address that can't be read is `unknown`.

## Confidence

Confidence is about how many *different kinds* of evidence there are, not how many rules fired. One foreign letter can set off three rules, but it's still one observation.

| Confidence | When |
|---|---|
| `low` | One kind of evidence, or nothing found |
| `medium` | Two or more kinds, or one signal with a weight of 0.7 or more, or a reputation match alone |
| `high` | A reputation match **and** enough signals to be suspicious without it |

"Nothing found" is always `low`, because looking at an address can't show that a site is fine.

## Reputation lookups

| Lookup | Effect |
|---|---|
| Match | `suspicious`, severity `high` |
| No record | None. It's added to the limitations |
| Failed | Without other evidence, the result is `unknown` instead of `not_detected` |
| Turned off | None |

A lookup can raise a result but never lower one.

## Why there's no "malicious"

An address and a reputation list can't prove intent, so the strongest thing Friday says is "suspicious, high severity, high confidence".

## False alarms

`engine/tests/popular_sites.txt` lists more than 100 well-known sites. A test fails if any of them gets a warning.

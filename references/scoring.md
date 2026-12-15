# Risk scoring

A report carries two numbers that answer different questions:

- **`overallRisk` (the band)**: how bad is the worst thing found?
- **`riskScore` (0–100)**: how much is there, for prioritising?

## Overall band: worst severity present

The band is the highest severity among the findings (`risk_band()` in
`scripts/normalize.py`):

| Worst finding present | Band |
|---|---|
| any critical | critical |
| else any high | high |
| else any medium | medium |
| else any low | low |
| no findings, every applicable engine ran, and files were scanned | clean |

The score never sets the band. A pile of medium or low findings stays `medium` or `low`.
One critical finding, such as a live secret, makes the band `critical`.

The band is **`unknown`** (with `riskScore: null`) when nothing can be concluded:

- the scan was `partial` or `failed` and found nothing, or
- the target held no files to scan.

A `partial` or `failed` scan that *does* find issues keeps its band and score. That band
and score are a floor, which the report marks with `riskScoreQualifier`.

## Risk score: weighted volume

The score is a weighted sum of the findings, capped at 100:

| Severity | Weight |
|---|---|
| critical | 40 |
| high | 20 |
| medium | 8 |
| low | 3 |
| info | 0 |

Findings on test or fixture paths drop one severity level before they are counted.
Low-confidence findings carry a `notes` explanation. The same advisory published under
several ids (GHSA, PYSEC, CVE) counts once per package version. Its other ids are listed
in `aliases`.

To change the risk appetite, edit `SEV_WEIGHT` in `scripts/normalize.py`.

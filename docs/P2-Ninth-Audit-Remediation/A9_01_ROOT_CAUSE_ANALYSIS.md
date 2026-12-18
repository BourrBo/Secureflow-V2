# A9-01 root cause

The replay on the verified v8 extraction reproduced 19 passes and four failures across the unchanged 23 distinct ninth-audit cases. The callable subset produced 18 passes and two failures in each timezone setting. The authenticated subset produced one pass and two failures.

| Reader fixture | Issue | Expiry | Trusted evaluation time | v8 result |
| --- | --- | --- | --- | --- |
| Current feed | 11:20:00.1234559Z | 11:20:00.1234567Z | 11:20:00.123456Z | Rejected as expired |
| Future feed | 11:20:00.1234567Z | 11:20:01.0000000Z | 11:20:00.123456Z | Admitted before issue |

Callable fixtures use October 6, 2026. The mounted fixture uses October 5, 2026 at 12:05 UTC, with the same subsecond positions. Its future expiry is 12:05:01.1234567Z. In the mounted replay a pinned current feed returned HTTP 503, and a future feed returned HTTP 200 with one authoritative MAL finding. The unrelated account returned 404.

In the v8 shared reader, AwareDatetime converted the seven-digit issue and expiration values to datetimes before the eligibility comparison. Their corresponding fractions were .123455, .123456 and .123456. At line 55 the floored future issue equaled the sampled clock and was admitted, while the floored future expiration equaled the clock and was rejected. The issue tail was recovered only after that check for the separate advisory revision cutoff. The expiration tail was never forwarded. The loss occurred in timestamp conversion and was used in the comparison before the API assembled coverage.

The historical endpoint keeps HTTP 503 when all configured evidence is missing, stale or invalid. A pin-verified future legacy feed with a well-formed validity window needs an explicit unavailable result for its authorized signals client. This distinction enables the unchanged audit expectation without treating a future feed as evaluated.

[Callable v8 replay](evidence/baseline-pure-utc.log) · [Authenticated v8 replay](evidence/baseline-http.log) · [Parser probe](evidence/probe-formats.log)

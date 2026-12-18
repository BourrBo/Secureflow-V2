# Feed validity boundary verification

The new test module derives outcomes from fixed UTC instants and an inclusive issue, exclusive expiration contract. It covers immediate before/equal/after comparisons, maximum freshness and lifetime bounds, precise time ordering inside one microsecond, arbitrary significant trailing digits, equivalent offsets and fractions, and second/day transitions.

The accepted legacy text spellings and numeric epoch seconds/milliseconds preserve exact instants. Legacy numeric parsing uses original decimal bytes even when binary float values collapse into the same microsecond. Malformed and missing values, naive timestamps, invalid offsets, reversed or equal issue/expiration, and excessive lifetime fail the gate. Unapproved and digest-mismatched data cannot enter pending coverage.

For reachability receipts created from the common feed, a controlled microsecond clock accepted an expiry with a nonzero tail and rejected exact expiry equality. This is the downstream consumer of the same verified expiry. The isolated API also checked valid MAL with expired licence input and valid licence with future, expired or malformed MAL.

[New cases](evidence/new.log) · [Authenticated outcomes](P2_AUTHENTICATED_API_VERIFICATION.md)

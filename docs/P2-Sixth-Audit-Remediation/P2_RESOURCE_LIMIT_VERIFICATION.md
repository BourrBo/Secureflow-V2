# Resource bounds and graph preservation

Limits are 5,000 rows per exact normalization or interval catalog, 50,000 rows of scan-wide candidate catalog work, 5,000 sorted distinct submitted input strings, and 500 returned matches. The existing 32 MiB snapshot and two-request admission gates remain. Confirmed direct exact matches continue under the global catalog work cap. Result fields expose incompleteness; direct and guarded resource checks are measured separately.

The v6 code preserves byte-identical Phase 3 implementation and the 64-reviewed-alternate fixture. See the handoff for local graph and advisory measurements. Representative release performance remains a separate owner gate.

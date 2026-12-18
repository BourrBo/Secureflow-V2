# A6-02 OSV revision integrity

The raw MAL snapshot treated present null withdrawal as omission, then emitted an authoritative signal with evaluated coverage. A newer active record with an affected object entered revision selection before its shape was checked, so the older eligible signal disappeared. Fourth and fifth audit protections for non-null date formats and newer withdrawals continue to apply.

v6 validates identity, UTC revision timestamps, withdrawal fields and usable selector structure before selecting eligible records. It preserves original timestamps for eligible earlier evidence, sanitizes partial coverage and keeps approved source metadata. The existing digest pin, purpose and expiry checks still guard the envelope.

[Selection contract](P2_REVISION_VALIDATION_AND_SELECTION_RULES.md) · [Replay contract](P2_ORIGINAL_AUDIT_CASE_REPLAY.md)

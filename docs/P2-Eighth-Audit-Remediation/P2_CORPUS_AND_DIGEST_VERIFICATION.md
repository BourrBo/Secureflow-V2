# Corpus and digest verification

The public and synthetic corpus replay compares all six outputs with both the original frozen reference and independently reproduced v7. The hash ledger identifies every exact changed field and distinguishes semantic result changes from snapshot metadata. Original labels and approved snapshots were preserved. Any new operational snapshot digest requires external approval.

[Exact field and digest comparison](evidence/corpus-delta.json) · [Maven T01](evidence/t01.log) · [Live native comparisons](evidence/native-live.log)

All 400 public and 108 synthetic evaluations reproduced. Four outputs are byte-identical to v7 and the earlier frozen reference. The provenance CSV changed only in evaluated_snapshot_sha256. The metrics JSON changed only in snapshot_sha256. The v7 snapshot 9224810110212dda9db58df6d664855c31684f0aa52dca0d422423d96b414342 became 64b3493a487aabe9163d814a72b06e7bd563accca9d3423b2b918d19ac8f17fd. Rebuilt table rows differ only in timestamp fields. Restoring significant incoming fractional digits accounts for the digest change. [Exact rebuilt table comparison](evidence/sqlite-delta.json)

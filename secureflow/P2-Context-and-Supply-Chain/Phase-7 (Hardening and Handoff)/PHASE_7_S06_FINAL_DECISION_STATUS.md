# S06 canonical evidence decision

**Partially resolved, decision open.** The native scanner pipeline and digest-keyed P2 capture can each create an evidence representation for the same scan. Native scan history and existing links remain authoritative in their current product views. P2 retains separately authorized imported/source evidence, append-only VEX reviews and separately approved publications. Passing scope and history tests verifies each current boundary.

The data owner must decide which authority owns the canonical SBOM/VEX record for native, imported and partner inputs. Consider keeping native canonical with immutable scoped P2 references; placing new records under P2 with backward-compatible native references; or retaining deliberate separate authorities with a declared identity, consumer and retention contract. The owner must choose treatment of duplicate captures, digests, historical referenced IDs and approvers, published artifacts, legal holds, authorized deletion, unavailable native records and any reconciliation exception.

For any authorized migration, inventory dependencies and hashes, preserve legacy identities, stage a non-destructive mapping, compare read/write provenance and independently check owner/project authorization, hold/delete parity and current/withdrawn publication retrieval. Obtain sign-off on rollback, ledger, audit trail and other-owner consumers before enabling cutover. No canonical authority was chosen and no records were consolidated.

[Owner register](PHASE_7_EXTERNAL_DEPENDENCIES_AND_OWNERS.md)

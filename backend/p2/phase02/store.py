from time import monotonic

from psycopg2.extras import Json, execute_values

from p2.phase00.contracts import GraphEdge
from p2.phase01.store import read_document
from p2.phase02.asset_source import observed_assets
from p2.phase02.graph import (
    EXTRACTOR_VERSION,
    MAX_EDGES,
    MAX_NODES,
    Node,
    Snapshot,
    project_sbom,
)
from services.db_service import get_db

REBUILD_INSERT_BATCH = 500
REBUILD_BUDGET_SECONDS = 8


class RebuildInProgress(Exception):
    pass


class RebuildBudgetExpired(Exception):
    pass


def rebuild(
    user_id: str, project_id: int, scan_id: int, digest: str
) -> Snapshot | None:
    deadline = monotonic() + REBUILD_BUDGET_SECONDS
    scope = user_id, project_id, scan_id, digest

    def remaining_ms() -> int:
        remaining = int((deadline - monotonic()) * 1000)
        if remaining <= 0:
            raise RebuildBudgetExpired
        return remaining

    with get_db() as conn, conn.cursor() as cur:

        def set_statement_budget() -> None:
            cur.execute(
                "SELECT set_config('statement_timeout', %s, true)",
                (f"{remaining_ms()}ms",),
            )

        def insert_batches(statement, rows) -> None:
            for start in range(0, len(rows), REBUILD_INSERT_BATCH):
                set_statement_budget()
                execute_values(
                    cur,
                    statement,
                    rows[start : start + REBUILD_INSERT_BATCH],
                    page_size=REBUILD_INSERT_BATCH,
                )

        set_statement_budget()
        cur.execute("SET LOCAL lock_timeout = '3s'")
        cur.execute(
            "SELECT pg_try_advisory_xact_lock(hashtextextended(%s, 0)) AS acquired",
            (f"sf_p2:graph:{user_id}/{project_id}",),
        )
        if not cur.fetchone()["acquired"]:
            raise RebuildInProgress
        set_statement_budget()
        document = read_document(cur, *scope)
        if document is None:
            return None
        snapshot = project_sbom(
            user_id, project_id, scan_id, document, check_budget=remaining_ms
        )
        additional = observed_assets(*scope, check_budget=remaining_ms)
        if additional:
            nodes = tuple(
                sorted((*snapshot.nodes, *additional), key=lambda node: node.id)
            )
            if len(nodes) > MAX_NODES:
                raise ValueError("Observed assets exceed the graph node limit")
            snapshot = snapshot.model_copy(update={"nodes": nodes})
        reconciliation = snapshot.model_dump(
            exclude={"nodes", "edges", "partial"}, mode="json"
        )
        set_statement_budget()
        cur.execute(
            """INSERT INTO sf_p2.graph_snapshots
               (user_id, project_id, scan_id, digest, extractor_version, observed_at, partial, reconciliation)
               VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
               ON CONFLICT (user_id, project_id, scan_id, digest) DO UPDATE
               SET extractor_version = EXCLUDED.extractor_version, partial = EXCLUDED.partial,
                   reconciliation = EXCLUDED.reconciliation""",
            (
                *scope,
                EXTRACTOR_VERSION,
                document.observed_at,
                snapshot.partial,
                Json(reconciliation),
            ),
        )
        set_statement_budget()
        cur.execute(
            "DELETE FROM sf_p2.graph_edges WHERE user_id=%s AND project_id=%s AND scan_id=%s AND digest=%s",
            scope,
        )
        set_statement_budget()
        cur.execute(
            "DELETE FROM sf_p2.graph_nodes WHERE user_id=%s AND project_id=%s AND scan_id=%s AND digest=%s",
            scope,
        )
        insert_batches(
            """INSERT INTO sf_p2.graph_nodes
                    (user_id, project_id, scan_id, digest, asset_id, kind, label, canonical_identity, evidence_refs)
                    VALUES %s""",
            [
                (
                    *scope,
                    node.id,
                    node.kind,
                    node.label,
                    node.identity,
                    list(node.evidence_refs),
                )
                for node in snapshot.nodes
            ],
        )
        insert_batches(
            """INSERT INTO sf_p2.graph_edges
                    (user_id, project_id, scan_id, digest, edge_id, source_asset_id, target_asset_id,
                     relationship_type, evidence_type, evidence_ref, evidence_level) VALUES %s""",
            [
                (
                    *scope,
                    edge.edge_id,
                    edge.source_asset_id,
                    edge.target_asset_id,
                    edge.relationship_type,
                    edge.evidence_type,
                    edge.evidence_ref,
                    edge.evidence_level,
                )
                for edge in snapshot.edges
            ],
        )
        remaining_ms()
    return snapshot


def latest(
    user_id: str, project_id: int, scanner: str | None = None
) -> tuple[dict, Snapshot] | None:
    with get_db() as conn, conn.cursor() as cur:
        cur.execute("SET LOCAL statement_timeout = '4s'")
        cur.execute("SET LOCAL lock_timeout = '3s'")
        # Read one MVCC snapshot so an overlapping rebuild cannot mix graph generations.
        cur.execute(
            """WITH selected AS (
                   SELECT g.user_id, g.project_id, g.scan_id, g.digest, g.extractor_version,
                          g.observed_at, g.partial, g.reconciliation, s.scan_type, d.origin,
                          d.engine_version, d.input_digest
                   FROM sf_p2.graph_snapshots AS g
                   JOIN public.scans AS s ON (s.user_id,s.project_id,s.id)=(g.user_id,g.project_id,g.scan_id)
                   JOIN sf_p2.sbom_documents AS d ON
                       (d.user_id,d.project_id,d.scan_id,d.digest)=(g.user_id,g.project_id,g.scan_id,g.digest)
                   WHERE g.user_id=%s AND g.project_id=%s
                     AND (%s::text IS NULL OR s.scan_type::text=%s)
                   ORDER BY g.observed_at DESC, g.scan_id DESC, g.digest LIMIT 1
               )
               SELECT g.*,
                      (SELECT COALESCE(json_agg(node ORDER BY node.id), '[]'::json) FROM (
                          SELECT n.asset_id AS id, n.kind, n.label, n.canonical_identity AS identity, n.evidence_refs
                          FROM sf_p2.graph_nodes AS n
                          WHERE (n.user_id,n.project_id,n.scan_id,n.digest)=(g.user_id,g.project_id,g.scan_id,g.digest)
                          ORDER BY n.asset_id LIMIT %s
                      ) AS node) AS node_rows,
                      (SELECT COALESCE(json_agg(edge ORDER BY edge.edge_id), '[]'::json) FROM (
                          SELECT e.edge_id, e.source_asset_id, e.target_asset_id, e.relationship_type,
                                 e.evidence_type, e.evidence_ref, e.evidence_level
                          FROM sf_p2.graph_edges AS e
                          WHERE (e.user_id,e.project_id,e.scan_id,e.digest)=(g.user_id,g.project_id,g.scan_id,g.digest)
                          ORDER BY e.edge_id LIMIT %s
                      ) AS edge) AS edge_rows
               FROM selected AS g""",
            (user_id, project_id, scanner, scanner, MAX_NODES + 1, MAX_EDGES + 1),
        )
        row = cur.fetchone()
    if not row:
        return None
    node_rows, edge_rows = row.pop("node_rows"), row.pop("edge_rows")
    if len(node_rows) > MAX_NODES or len(edge_rows) > MAX_EDGES:
        raise ValueError(
            "Stored graph exceeds the current limits. Rebuild the snapshot."
        )
    nodes = tuple(Node.model_validate(value) for value in node_rows)
    edges = tuple(
        GraphEdge(
            **{
                **value,
                "evidence_level": "DECLARED"
                if row["origin"] == "customer"
                else value["evidence_level"],
            },
            evidence_origin=row["origin"],
            tenant_id=user_id,
            project_id=project_id,
            scan_id=row["scan_id"],
            extractor_version=row["extractor_version"],
            observed_at=row["observed_at"],
        )
        for value in edge_rows
    )
    return dict(row), Snapshot(
        nodes=nodes, edges=edges, partial=row["partial"], **row["reconciliation"]
    )

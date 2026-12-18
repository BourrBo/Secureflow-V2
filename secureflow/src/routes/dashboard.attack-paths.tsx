import { useMemo, useState } from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, ArrowDown, Network, ShieldAlert } from "lucide-react";
import { PageHeader, Panel, ErrorState, EmptyState } from "@/components/dashboard/primitives";
import { Button } from "@/components/ui/button";
import { attackPathsQuery, projectsQuery } from "@/lib/queries";
import { api } from "@/lib/api";

export const Route = createFileRoute("/dashboard/attack-paths")({ component: AttackPaths });

function AttackPaths() {
  const projects = useQuery(projectsQuery());
  const [selectedProject, setSelectedProject] = useState("");
  const activeProject = projects.data?.find((project) => project.id === selectedProject) ?? projects.data?.[0];
  const graph = useQuery({
    ...attackPathsQuery(activeProject?.id ?? "0"),
    enabled: Boolean(activeProject),
  });
  const p2Evidence = useQuery({
    queryKey: ["p2", "legacy-path-evidence", activeProject?.id],
    queryFn: () => api.getP2LegacyPathEvidence(activeProject?.id ?? "0"),
    enabled: Boolean(activeProject) && import.meta.env.VITE_P2_CONTEXT_ENABLED === "true",
  });
  const labels = useMemo(
    () => new Map((graph.data?.nodes ?? []).map((node) => [node.id, node.label])),
    [graph.data?.nodes],
  );

  return (
    <>
      <PageHeader
        eyebrow="Risk intelligence"
        title="Attack paths"
        description="Potential paths from a declared public project to active high impact findings, with each relationship linked to its source records."
        actions={activeProject ? (
          <select
            aria-label="Project"
            value={activeProject.id}
            onChange={(event) => setSelectedProject(event.target.value)}
            className="h-9 max-w-64 rounded-md border border-border bg-background px-3 text-sm"
          >
            {projects.data?.map((project) => <option key={project.id} value={project.id}>{project.name}</option>)}
          </select>
        ) : undefined}
      />

      {projects.error ? <ErrorState error={projects.error} /> : projects.isLoading ? (
        <Panel>Loading project graph…</Panel>
      ) : !activeProject ? (
        <EmptyState icon={Network} title="No projects to map" description="Run a scan to create a project, then add its deployment context from the Projects page." />
      ) : graph.error ? <ErrorState error={graph.error} /> : graph.isLoading ? (
        <Panel>Building the project graph…</Panel>
      ) : graph.data ? (
        <div className="space-y-4">
          <Panel>
            <div className="flex flex-wrap items-center gap-3">
              <div className="grid h-9 w-9 place-items-center rounded-lg bg-primary/10 text-primary"><Network className="h-4 w-4" /></div>
              <div className="min-w-0 flex-1">
                <div className="font-medium">{graph.data.project.name}</div>
                <div className="text-xs text-muted-foreground">
                  {graph.data.project.internet_exposure ?? "unknown"} exposure · {graph.data.project.environment ?? "unknown"} · {graph.data.project.business_criticality ?? "unknown"} business criticality
                </div>
              </div>
              <div className="text-right font-mono text-xs text-muted-foreground">
                {graph.data.nodes.length} nodes · {graph.data.edges.length} relationships
              </div>
            </div>
            {graph.data.truncated && <p className="mt-3 text-xs text-warning">Showing a bounded subset. Refine the project or scan scope to see additional relationships.</p>}
          </Panel>

          {graph.data.project.internet_exposure !== "public" && (
            <Panel className="flex items-start gap-3">
              <AlertTriangle className="mt-0.5 h-4 w-4 text-warning" />
              <div>
                <div className="text-sm font-medium">Public entry point not established</div>
                <p className="mt-1 text-xs leading-relaxed text-muted-foreground">Attack paths start only when the project is explicitly marked Public. Set exposure on the Projects page when that reflects a verified deployment.</p>
                <Button asChild variant="outline" size="sm" className="mt-3"><Link to="/dashboard/projects">Open project context</Link></Button>
              </div>
            </Panel>
          )}

          {graph.data.paths.length === 0 ? (
            <EmptyState
              icon={ShieldAlert}
              title={graph.data.project.internet_exposure === "public" ? "No high impact paths found in current scan data" : "No attack paths to display"}
              description="This view includes active Critical or High findings, findings with a risk score of 70 or more, and CISA KEV matches. It does not prove that unlisted components are safe or reachable."
            />
          ) : graph.data.paths.map((path) => (
            <Panel key={path.id}>
              <div className="flex flex-wrap items-center gap-2">
                <span className="rounded border border-critical/30 bg-critical/10 px-2 py-1 font-mono text-[10px] uppercase text-critical">Potential path</span>
                <span className="font-mono text-xs text-muted-foreground">Risk {path.risk_score ?? "—"}/100</span>
                {path.kev_status === "listed" && <span className="rounded bg-critical/10 px-2 py-1 font-mono text-[10px] text-critical">CISA KEV</span>}
                <span className="ml-auto text-xs text-muted-foreground">{path.severity} · finding #{path.finding_id}</span>
              </div>
              <div className="mt-4 flex flex-col items-start gap-1.5">
                {path.nodes.map((nodeId, index) => (
                  <div key={`${path.id}:${nodeId}`} className="flex flex-col items-start gap-1.5">
                    <div className="rounded-md border border-border bg-secondary/30 px-3 py-2 text-sm">{labels.get(nodeId) ?? nodeId}</div>
                    {index < path.nodes.length - 1 && <ArrowDown className="ml-4 h-3.5 w-3.5 text-muted-foreground" />}
                  </div>
                ))}
              </div>
              <p className="mt-3 text-xs leading-relaxed text-muted-foreground">{path.basis}</p>
              <Button asChild variant="ghost" size="sm" className="mt-2 px-0">
                <Link to="/dashboard/findings" search={{ q: String(path.finding_id), project_id: activeProject.id, scan_id: undefined }}>Review finding</Link>
              </Button>
            </Panel>
          ))}
        </div>
      ) : null}
      {Object.entries(p2Evidence.data?.evidence_by_finding ?? {}).map(([findingId, evidence]) => (
        <PathEvidence key={findingId} findingId={findingId} evidence={evidence} />
      ))}
    </>
  );
}

function PathEvidence({
  evidence,
  findingId,
}: {
  evidence: Awaited<ReturnType<typeof api.getP2LegacyPathEvidence>>["evidence_by_finding"][string];
  findingId: string;
}) {
  return (
    <details className="mt-3 text-xs text-muted-foreground">
      <summary className="cursor-pointer">
        Correlated scan evidence for finding #{findingId}
      </summary>
      <div className="mt-2 space-y-1">
        <div>Scan #{evidence.scan_id}</div>
        {evidence.score_version && <div>Risk score version {evidence.score_version}</div>}
        {evidence.sbom && (
          <div className="break-all">
            {evidence.sbom.product} · Trivy {evidence.sbom.engine_version} · SBOM{" "}
            {evidence.sbom.digest}
          </div>
        )}
        {evidence.reviews.map((review) => (
          <div key={review.id}>
            VEX review #{review.id} · {review.status}
          </div>
        ))}
      </div>
    </details>
  );
}

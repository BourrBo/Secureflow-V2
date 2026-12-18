import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRight, Network } from "lucide-react";
import { Button } from "@/components/ui/button";
import { EmptyState, ErrorState, PageHeader, Panel } from "@/components/dashboard/primitives";
import { request } from "@/lib/api";
import { projectScansQuery, projectsQuery } from "@/lib/queries";
import { SignalEvidence } from "../Phase-6 (Supply Chain Intelligence)/SignalEvidence";
import { ReachabilityEvidence } from "../Phase-4 (Reachability Adapters)/ReachabilityEvidence";
import type { GraphEdge } from "../Phase-0 (Ground Truth and Safety Net)/contracts/p2-v1";

type Asset = {
  id: string;
  kind: string;
  label: string;
  identity: string;
  evidence_refs: string[];
};

type Graph = {
  state: "empty" | "partial" | "ready";
  nodes: Asset[];
  edges: GraphEdge[];
  scan_id?: number;
  observed_at?: string;
  extractor_version?: string | null;
  context_asset_ids?: string[];
  unavailable_filters?: ("environment" | "kev")[];
  provenance?: {
    sbom_digest: string;
    input_digest: string;
    scanner: string;
    origin: string;
    engine_version: string | null;
  };
  vex_reviews?: { id: number; vulnerability: string; status: string; reviewed_at: string }[];
  finding_ids?: number[];
  environment_options?: string[];
  kev_available?: boolean;
  selected_environment?: { name: string; evidence_ref: string } | null;
  selected_risk?: {
    finding_id: number;
    risk_score: number | null;
    score_version: string | null;
    cisa_kev: boolean | null;
  }[];
  next_offset: number | null;
};

type DependencyPaths = {
  paths: {
    asset_labels: string[];
    edge_ids: string[];
    evidence_origins?: string[];
    evidence_refs?: string[];
    risk?: NonNullable<Graph["selected_risk"]>[number] | null;
    validation_refs?: string[];
    evidence_level:
      "Potential Lead" | "Evidence-backed Path" | "Validated in Authorised Test Environment";
  }[];
  truncated: boolean;
  partial?: boolean;
};

const label = (value: string) => value.replaceAll("_", " ").toLowerCase();
const selectStyle = "h-9 max-w-full rounded-md border bg-background px-3 text-sm";
const reachabilityStatuses = [
  "UNKNOWN",
  "NOT_SUPPORTED",
  "PRESENT",
  "REFERENCED",
  "REACHABLE",
  "NOT_REACHED_BY_ANALYSIS",
  "SOURCE_TO_SINK",
  "NO_PATH_IN_SUPPORTED_ANALYSIS",
  "DECLARED_PUBLIC",
  "CONNECTED_BY_CONFIG",
  "PRIVATE_BY_CONFIG",
  "MASKED",
  "CUSTOMER_VALIDATED",
  "REPRODUCED",
  "NOT_REPRODUCED_IN_TEST",
  "NEEDS_REVIEW",
  "IMAGE_COMPONENT_PRESENT",
  "DEPLOYED_AS",
  "RUNTIME_EVIDENCE_AVAILABLE",
];

export function ContextGraph() {
  const [project, setProject] = useState("");
  const [scan, setScan] = useState("");
  const [asset, setAsset] = useState("");
  const [level, setLevel] = useState("");
  const [kind, setKind] = useState("");
  const [scanner, setScanner] = useState("");
  const [severity, setSeverity] = useState("");
  const [reachability, setReachability] = useState("");
  const [assessmentMode, setAssessmentMode] = useState("");
  const [environment, setEnvironment] = useState("");
  const [kev, setKev] = useState("");
  const [offset, setOffset] = useState(0);
  const [table, setTable] = useState(false);
  const [signalScope, setSignalScope] = useState<string | null>(null);
  const [finding, setFinding] = useState<number | null>(null);
  const [selection, setSelection] = useState<{ kind: "node" | "edge"; id: string } | null>(null);
  const queryClient = useQueryClient();
  const projects = useQuery(projectsQuery());
  const scans = useQuery({ ...projectScansQuery(project), enabled: !!project });
  const path = `/api/p2/v1/projects/${project}`;
  const graph = useQuery({
    queryKey: [
      "p2-graph",
      project,
      asset,
      level,
      kind,
      scanner,
      severity,
      reachability,
      assessmentMode,
      environment,
      kev,
      offset,
    ],
    enabled: !!project,
    retry: false,
    queryFn: ({ signal }) => {
      const params = new URLSearchParams({ limit: "24", offset: String(offset) });
      if (asset) params.set("asset", asset);
      if (level) params.set("evidence_level", level);
      if (kind) params.set("kind", kind);
      if (scanner) params.set("scanner", scanner);
      if (severity) params.set("severity", severity);
      if (reachability) params.set("reachability", reachability);
      if (assessmentMode) params.set("assessment_mode", assessmentMode);
      if (environment) params.set("environment", environment);
      if (kev) params.set("kev", kev);
      return request<Graph>(`${path}/graph?${params}`, { signal });
    },
  });
  const graphScan = graph.data?.scan_id;
  const graphDigest = graph.data?.provenance?.sbom_digest;
  const paths = useQuery({
    queryKey: ["p2-paths", project, asset, scanner, graphScan, graphDigest],
    enabled: !!project && !!asset && !!graphScan && !!graphDigest && !graph.isError,
    retry: false,
    queryFn: ({ signal }) => {
      const params = new URLSearchParams({
        depth: "3",
        limit: "12",
        scan_id: String(graphScan),
        sbom_digest: graphDigest ?? "",
      });
      if (scanner) params.set("scanner", scanner);
      return request<DependencyPaths>(`${path}/graph/paths/${asset}?${params}`, { signal });
    },
  });
  const ingest = useMutation({
    mutationFn: async ({
      file,
      scanId,
      projectPath,
    }: {
      file: File;
      scanId: string;
      projectPath: string;
    }) => {
      if (file.size > 2 * 1024 * 1024) throw new Error("SBOM exceeds the 2 MiB limit.");
      const result = await request<{ digest: string }>(`${projectPath}/scans/${scanId}/sboms`, {
        method: "POST",
        body: await file.text(),
      });
      await request(`${projectPath}/graph/rebuild/${scanId}/${result.digest}`, { method: "POST" });
    },
    onSuccess: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["p2-graph"] }),
        queryClient.invalidateQueries({ queryKey: ["p2-paths"] }),
      ]);
    },
  });

  function resetView(nextAsset = "") {
    setAsset(nextAsset);
    setSignalScope(null);
    setFinding(null);
    setSelection(null);
    setOffset(0);
  }

  const currentGraph = graph.isError ? undefined : graph.data;
  const nodes = new Map(currentGraph?.nodes.map((node) => [node.id, node]));
  const graphEdges = currentGraph?.edges ?? [];
  const contextIds = new Set(currentGraph?.context_asset_ids);
  const currentSignalScope = project + ":" + graphScan + ":" + graphDigest;
  const detail =
    selection?.kind === "node"
      ? nodes.get(selection.id)
      : graphEdges.find((edge) => edge.edge_id === selection?.id);
  return (
    <>
      <PageHeader
        eyebrow="Workspace"
        title="Dependency graph"
        description="Inspect code-to-deploy relationships and the evidence behind them."
      />
      <Panel title="Graph scope">
        <div className="flex flex-wrap items-end gap-3">
          <label className="grid gap-1 text-sm">
            Project
            <select
              className={selectStyle}
              value={project}
              onChange={(event) => {
                setProject(event.target.value);
                setScan("");
                setEnvironment("");
                setKev("");
                ingest.reset();
                resetView();
              }}
            >
              <option value="">Choose a project</option>
              {projects.data?.map((item) => (
                <option key={item.id} value={item.id}>
                  {item.name}
                </option>
              ))}
            </select>
          </label>
          <label className="grid gap-1 text-sm">
            Asset type
            <select
              className={selectStyle}
              value={kind}
              onChange={(event) => {
                setKind(event.target.value);
                resetView();
              }}
            >
              <option value="">All assets</option>
              {["package", "repository", "image", "infrastructure", "endpoint", "application"].map(
                (value) => (
                  <option key={value}>{value}</option>
                ),
              )}
            </select>
          </label>
          <label className="grid gap-1 text-sm">
            Scanner
            <select
              aria-label="Scanner"
              className={selectStyle}
              value={scanner}
              onChange={(event) => {
                setScanner(event.target.value);
                setEnvironment("");
                setKev("");
                resetView();
              }}
            >
              <option value="">All scanners</option>
              {["sast", "sca", "iac", "secrets", "container", "dast"].map((value) => (
                <option key={value} value={value}>
                  {value === "container" || value === "secrets" ? value : value.toUpperCase()}
                </option>
              ))}
            </select>
          </label>
          <label className="grid gap-1 text-sm">
            Evidence
            <select
              className={selectStyle}
              value={level}
              onChange={(event) => {
                setLevel(event.target.value);
                resetView();
              }}
            >
              <option value="">All levels</option>
              {["DECLARED", "PARSED", "INFERRED", "VALIDATED"].map((value) => (
                <option key={value} value={value}>
                  {label(value)}
                </option>
              ))}
            </select>
          </label>
          <label className="grid gap-1 text-sm">
            Finding severity
            <select
              aria-label="Finding severity"
              className={selectStyle}
              value={severity}
              onChange={(event) => {
                setSeverity(event.target.value);
                resetView();
              }}
            >
              <option value="">Any severity</option>
              {["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"].map((value) => (
                <option key={value} value={value}>
                  {label(value)}
                </option>
              ))}
            </select>
          </label>
          <label className="grid gap-1 text-sm">
            Recorded reachability
            <select
              aria-label="Recorded reachability"
              className={selectStyle}
              value={reachability}
              onChange={(event) => {
                setReachability(event.target.value);
                resetView();
              }}
            >
              <option value="">Any assessment</option>
              {reachabilityStatuses.map((value) => (
                <option key={value} value={value}>
                  {label(value)}
                </option>
              ))}
            </select>
          </label>
          <label className="grid gap-1 text-sm">
            Assessment evidence
            <select
              className={selectStyle}
              value={assessmentMode}
              onChange={(event) => {
                setAssessmentMode(event.target.value);
                resetView();
              }}
            >
              <option value="">Any evidence type</option>
              {["passive", "declared", "evidence_backed", "validated", "inconclusive"].map(
                (value) => (
                  <option key={value} value={value}>
                    {label(value)}
                  </option>
                ),
              )}
            </select>
          </label>
          <label className="grid gap-1 text-sm">
            Environment
            <select
              aria-label="Environment"
              className={selectStyle}
              value={environment}
              disabled={!environment && !currentGraph?.environment_options?.length}
              onChange={(event) => {
                setEnvironment(event.target.value);
                resetView();
              }}
            >
              <option value="">
                {currentGraph?.environment_options?.length
                  ? "All environments"
                  : "Environment unavailable"}
              </option>
              {environment && !currentGraph?.environment_options?.includes(environment) && (
                <option value={environment}>{environment} (unavailable)</option>
              )}
              {currentGraph?.environment_options?.map((name) => (
                <option key={name} value={name}>
                  {name}
                </option>
              ))}
            </select>
          </label>
          <label className="grid gap-1 text-sm">
            Known exploited
            <select
              aria-label="Known exploited"
              className={selectStyle}
              value={kev}
              disabled={!kev && !currentGraph?.kev_available}
              onChange={(event) => {
                setKev(event.target.value);
                resetView();
              }}
            >
              <option value="">
                {currentGraph?.kev_available ? "Any reported status" : "KEV unavailable"}
              </option>
              <option value="true" disabled={!currentGraph?.kev_available && kev !== "true"}>
                Listed in KEV
              </option>
              <option value="false" disabled={!currentGraph?.kev_available && kev !== "false"}>
                Reported as not listed
              </option>
            </select>
          </label>
          <Button size="sm" variant="outline" aria-pressed={table} onClick={() => setTable(!table)}>
            {table ? "Graph view" : "Table view"}
          </Button>
          {asset && (
            <Button size="sm" variant="outline" onClick={() => resetView()}>
              Clear asset focus
            </Button>
          )}
        </div>
        {!!currentGraph?.unavailable_filters?.length && (
          <p role="status" className="mt-3 text-sm text-muted-foreground">
            The selected {currentGraph.unavailable_filters.join(" and ")} filter has no available
            source data for this graph. Clear it to inspect the available evidence.
          </p>
        )}
        {projects.isError && <ErrorState error={projects.error} />}
        {project && (
          <div className="mt-4 flex flex-wrap items-end gap-3 border-t pt-4">
            <label className="grid gap-1 text-sm">
              Scan for import
              <select
                className={selectStyle}
                value={scan}
                onChange={(event) => setScan(event.target.value)}
              >
                <option value="">Choose a scan</option>
                {scans.data?.map((item) => (
                  <option key={item.id} value={item.id}>
                    {item.moduleLabel} · {item.id}
                  </option>
                ))}
              </select>
            </label>
            <label className="grid gap-1 text-sm">
              CycloneDX JSON
              <input
                className="max-w-full text-sm"
                type="file"
                accept=".json,application/json"
                disabled={!scan || ingest.isPending}
                onChange={(event) => {
                  const file = event.target.files?.[0];
                  if (file) ingest.mutate({ file, scanId: scan, projectPath: path });
                  event.target.value = "";
                }}
              />
            </label>
            {ingest.isPending && (
              <p role="status" className="text-sm">
                Importing and rebuilding the graph…
              </p>
            )}
            {ingest.isError && <ErrorState error={ingest.error} />}
            {scans.isError && <ErrorState error={scans.error} />}
          </div>
        )}
      </Panel>
      {graph.isLoading && (
        <p role="status" className="text-sm">
          Loading graph…
        </p>
      )}
      {graph.isError && (
        <ErrorState
          error={graph.error}
          action={<Button onClick={() => graph.refetch()}>Retry</Button>}
        />
      )}
      {(!project || currentGraph?.state === "empty") && (
        <EmptyState
          icon={Network}
          title={project ? "No graph for this project" : "Choose a project"}
        />
      )}
      {currentGraph && currentGraph.state !== "empty" && (
        <Panel title={asset ? "Connected assets" : "Assets and relationships"}>
          {currentGraph.state === "partial" && (
            <p role="status" className="mb-3 text-sm text-amber-600">
              Some SBOM records could not be mapped to assets.
            </p>
          )}
          {nodes.size === 0 && !currentGraph.unavailable_filters?.length && (
            <p className="text-sm text-muted-foreground">No assets match these filters.</p>
          )}
          {table ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-sm">
                <caption className="sr-only">Relationships in the current graph page</caption>
                <thead>
                  <tr>
                    <th scope="col">Source</th>
                    <th scope="col">Relationship</th>
                    <th scope="col">Target</th>
                    <th scope="col">Evidence</th>
                  </tr>
                </thead>
                <tbody>
                  {graphEdges.map((edge) => (
                    <tr key={edge.edge_id} className="border-t">
                      <td>{nodes.get(edge.source_asset_id)?.label}</td>
                      <td>{label(edge.relationship_type)}</td>
                      <td>{nodes.get(edge.target_asset_id)?.label}</td>
                      <td>
                        <Button
                          variant="ghost"
                          size="sm"
                          onClick={() => setSelection({ kind: "edge", id: edge.edge_id })}
                        >
                          {label(edge.evidence_level)}
                        </Button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {graphEdges.length === 0 && (
                <p className="text-sm text-muted-foreground">No relationships in this view.</p>
              )}
            </div>
          ) : (
            <div className="grid gap-2 md:grid-cols-2">
              {graphEdges.map((edge) => (
                <button
                  type="button"
                  key={edge.edge_id}
                  onClick={() => setSelection({ kind: "edge", id: edge.edge_id })}
                  className="flex items-center justify-between gap-2 rounded-md border px-3 py-2 text-left text-sm hover:border-primary"
                >
                  <span className="min-w-0 break-all">
                    {nodes.get(edge.source_asset_id)?.label}
                  </span>
                  <ArrowRight
                    className="h-4 w-4 shrink-0 text-primary"
                    aria-label={label(edge.relationship_type)}
                  />
                  <span className="min-w-0 break-all">
                    {nodes.get(edge.target_asset_id)?.label}
                  </span>
                  <span className="shrink-0 rounded border px-1.5 py-0.5 text-xs">
                    {label(edge.evidence_level)}
                  </span>
                </button>
              ))}
            </div>
          )}
          <ul className="mt-4 grid gap-2 md:grid-cols-2">
            {Array.from(nodes.values()).map((node) => (
              <li
                key={node.id}
                className="flex items-center justify-between gap-2 rounded-md border px-2"
              >
                <Button
                  size="sm"
                  variant="ghost"
                  className="max-w-[75%] overflow-hidden"
                  onClick={() => setSelection({ kind: "node", id: node.id })}
                >
                  {node.label}
                  {contextIds.has(node.id) && (
                    <span className="ml-1 text-xs text-muted-foreground">(context)</span>
                  )}
                </Button>
                <Button size="sm" variant="ghost" onClick={() => resetView(node.id)}>
                  Expand
                </Button>
              </li>
            ))}
          </ul>
          <div className="mt-3 flex gap-2">
            {offset > 0 && (
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  setSelection(null);
                  setOffset(Math.max(offset - 24, 0));
                }}
              >
                Previous
              </Button>
            )}
            {currentGraph.next_offset !== null && (
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  setSelection(null);
                  setOffset(currentGraph.next_offset ?? 0);
                }}
              >
                Next
              </Button>
            )}
          </div>
        </Panel>
      )}
      {asset && (
        <Panel title="Dependency paths">
          {paths.isLoading && (
            <p role="status" className="text-sm">
              Loading paths…
            </p>
          )}
          {paths.isError && (
            <ErrorState
              error={paths.error}
              action={
                <Button
                  onClick={async () => {
                    const refreshed = await graph.refetch();
                    if (
                      refreshed.data?.scan_id === graphScan &&
                      refreshed.data?.provenance?.sbom_digest === graphDigest
                    ) {
                      await paths.refetch();
                    }
                  }}
                >
                  Refresh graph
                </Button>
              }
            />
          )}
          {paths.data && !paths.isError && !!currentGraph && (
            <ul className="space-y-2 text-sm">
              {paths.data.paths.length === 0 && (
                <li>No supported outgoing dependencies in the current evidence.</li>
              )}
              {paths.data.paths.map((result) => (
                <li key={result.edge_ids.join("/")}>
                  <span className="mr-2 font-medium">{result.evidence_level}</span>
                  <span className="break-words text-muted-foreground">
                    {result.asset_labels.join(" → ")}
                  </span>
                  {!!result.evidence_origins?.length && (
                    <span className="ml-2 text-muted-foreground">
                      (
                      {result.evidence_origins
                        .map((origin) => (origin === "customer" ? "customer declaration" : origin))
                        .join(", ")}
                      )
                    </span>
                  )}
                  <details className="mt-1">
                    <summary className="cursor-pointer">Path evidence</summary>
                    <p className="mt-1">Scan #{graphScan}</p>
                    {result.risk && (
                      <p>
                        Finding #{result.risk.finding_id} ·{" "}
                        {result.risk.risk_score === null
                          ? "Risk score unavailable"
                          : "Risk " +
                            result.risk.risk_score +
                            " (" +
                            result.risk.score_version +
                            ")"}
                        {" · "}
                        {result.risk.cisa_kev === null
                          ? "KEV unknown"
                          : result.risk.cisa_kev
                            ? "Listed in KEV"
                            : "Reported as not listed"}
                      </p>
                    )}
                    {[...(result.evidence_refs ?? []), ...(result.validation_refs ?? [])].map(
                      (reference, index) => (
                        <div key={index} className="break-all font-mono">
                          {reference}
                        </div>
                      ),
                    )}
                  </details>
                </li>
              ))}
              {paths.data.partial && (
                <li className="text-muted-foreground">
                  Partial graph evidence limits this result.
                </li>
              )}
              {paths.data.truncated && (
                <li className="text-muted-foreground">
                  Additional paths exceed this view's limits.
                </li>
              )}
            </ul>
          )}
        </Panel>
      )}
      {currentGraph?.provenance && (
        <Panel title="SBOM provenance">
          <dl className="grid gap-2 text-sm">
            <div>
              <dt>Source</dt>
              <dd>
                {currentGraph.provenance.origin} · {currentGraph.provenance.scanner}
              </dd>
            </div>
            {currentGraph.provenance.engine_version && (
              <div>
                <dt>Engine version</dt>
                <dd>{currentGraph.provenance.engine_version}</dd>
              </div>
            )}
            <div>
              <dt>SBOM digest</dt>
              <dd className="break-all font-mono">{currentGraph.provenance.sbom_digest}</dd>
            </div>
            <div>
              <dt>Input digest</dt>
              <dd className="break-all font-mono">{currentGraph.provenance.input_digest}</dd>
            </div>
          </dl>
          <p className="mt-3 text-sm">
            Scan #{currentGraph.scan_id} · Graph extractor{" "}
            {currentGraph.extractor_version ?? "unavailable"}
            {currentGraph.observed_at &&
              " · " + new Date(currentGraph.observed_at).toLocaleString()}
          </p>
          {!!currentGraph.finding_ids?.length && (
            <div className="mt-3 flex flex-wrap items-center gap-2 text-sm">
              <span>Observed findings</span>
              {currentGraph.finding_ids.map((id) => (
                <Button
                  key={id}
                  variant="outline"
                  size="sm"
                  aria-pressed={finding === id}
                  onClick={() => setFinding(finding === id ? null : id)}
                >
                  Finding #{id} reachability
                </Button>
              ))}
            </div>
          )}
          {finding !== null && currentGraph.finding_ids?.includes(finding) && (
            <ReachabilityEvidence
              key={project + ":" + finding}
              projectId={project}
              findingId={finding}
            />
          )}
          {graphScan && graphDigest && (
            <div className="mt-3">
              <Button
                size="sm"
                variant="outline"
                aria-expanded={signalScope === currentSignalScope}
                onClick={() =>
                  setSignalScope(signalScope === currentSignalScope ? null : currentSignalScope)
                }
              >
                Supply-chain signals
              </Button>
              {signalScope === currentSignalScope && (
                <SignalEvidence
                  key={currentSignalScope}
                  project={project}
                  scan={graphScan}
                  digest={graphDigest}
                />
              )}
            </div>
          )}
          {currentGraph.selected_environment && (
            <p className="mt-3 break-words text-sm">
              Environment {currentGraph.selected_environment.name} ·{" "}
              {currentGraph.selected_environment.evidence_ref}
            </p>
          )}
          {!!currentGraph.selected_risk?.length && (
            <ul className="mt-3 space-y-1 text-sm">
              {currentGraph.selected_risk.map((risk) => (
                <li key={risk.finding_id}>
                  Finding #{risk.finding_id} ·{" "}
                  {risk.risk_score === null
                    ? "Risk score unavailable"
                    : "Risk " + risk.risk_score + " (" + risk.score_version + ")"}
                  {" · "}
                  {risk.cisa_kev === null
                    ? "KEV unknown"
                    : risk.cisa_kev
                      ? "Listed in KEV"
                      : "Reported as not listed"}
                </li>
              ))}
            </ul>
          )}
          {!!currentGraph.vex_reviews?.length && (
            <ul className="mt-3 space-y-1 text-sm">
              {currentGraph.vex_reviews.map((review) => (
                <li key={review.id}>
                  VEX review #{review.id} · {review.vulnerability} · {label(review.status)}
                </li>
              ))}
            </ul>
          )}
        </Panel>
      )}
      {detail && (
        <Panel title="Evidence">
          {"edge_id" in detail ? (
            <dl className="grid gap-2 text-sm">
              <div>
                <dt>Relationship</dt>
                <dd>{label(detail.relationship_type)}</dd>
              </div>
              <div>
                <dt>Source and scan</dt>
                <dd>
                  {detail.evidence_origin === "customer"
                    ? "Customer declaration"
                    : detail.evidence_origin}
                  {" · "}Scan #{detail.scan_id} · {detail.extractor_version}
                </dd>
              </div>
              <div>
                <dt>Level</dt>
                <dd>{label(detail.evidence_level)}</dd>
              </div>
              <div>
                <dt>Observation</dt>
                <dd>{new Date(detail.observed_at).toLocaleString()}</dd>
              </div>
              <div>
                <dt>Reference</dt>
                <dd className="break-all font-mono">{detail.evidence_ref || "Unavailable"}</dd>
              </div>
            </dl>
          ) : (
            <dl className="grid gap-2 text-sm">
              <div>
                <dt>Asset</dt>
                <dd className="break-all">{detail.identity}</dd>
              </div>
              <div>
                <dt>Scan</dt>
                <dd>#{currentGraph?.scan_id}</dd>
              </div>
              <div>
                <dt>References</dt>
                <dd className="break-all font-mono">
                  {detail.evidence_refs.length ? detail.evidence_refs.join(", ") : "Unavailable"}
                </dd>
              </div>
              {asset !== detail.id && detail.kind === "package" && (
                <div>
                  <dt>Finding and VEX references</dt>
                  <dd>
                    <Button size="sm" variant="ghost" onClick={() => resetView(detail.id)}>
                      Inspect this asset
                    </Button>
                  </dd>
                </div>
              )}
            </dl>
          )}
        </Panel>
      )}
    </>
  );
}

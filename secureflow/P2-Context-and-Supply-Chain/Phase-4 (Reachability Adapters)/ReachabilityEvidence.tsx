import { useQuery } from "@tanstack/react-query";
import { request } from "@/lib/api";

type ReachabilityResponse = {
  result: {
    status: string;
    engine: string | null;
    engine_version: string | null;
    language: string | null;
    evidence_ref: string | null;
    limitations: string[];
  } | null;
  evidence: {
    source: string;
    analysis_state: string;
    analysis_kind: string | null;
    observed_at: string | null;
  };
  reason?: string;
};

const states: Record<string, string> = {
  missing: "No completed analysis is available.",
  stale: "The recorded analysis is stale.",
  incomplete: "Analysis failed or did not complete.",
  inconclusive: "The available analysis is inconclusive.",
  unsupported: "This analysis mode is unsupported.",
  ineligible: "The evidence does not match the required scope or coverage.",
  conflicting: "Conflicting evidence requires review.",
};

function label(value: string) {
  return value.replaceAll("_", " ").toLowerCase();
}

export function ReachabilityEvidence({
  projectId,
  findingId,
}: {
  projectId: string;
  findingId: number;
}) {
  const evidence = useQuery({
    queryKey: ["p2-reachability", projectId, findingId],
    retry: false,
    queryFn: ({ signal }) =>
      request<ReachabilityResponse>(
        "/api/p2/v1/projects/" + projectId + "/findings/" + findingId + "/reachability",
        { signal },
      ),
  });

  return (
    <section
      aria-label={"Reachability for finding " + findingId}
      className="mt-3 space-y-2 border-t pt-3 text-sm"
    >
      <h3 className="font-medium">Reachability for finding #{findingId}</h3>
      {evidence.isLoading && <p role="status">Loading reachability evidence…</p>}
      {evidence.isError && <p role="status">Reachability evidence is unavailable.</p>}
      {evidence.data && !evidence.isError && (
        <>
          <p>
            <strong>{label(evidence.data.result?.status ?? "UNKNOWN")}</strong>
          </p>
          {states[evidence.data.evidence.analysis_state] && (
            <p>{states[evidence.data.evidence.analysis_state]}</p>
          )}
          <dl className="space-y-1 text-muted-foreground">
            <div>
              <dt className="inline">Source </dt>
              <dd className="inline">{label(evidence.data.evidence.source)}</dd>
            </div>
            {evidence.data.evidence.analysis_kind && (
              <div>
                <dt className="inline">Mode </dt>
                <dd className="inline">{label(evidence.data.evidence.analysis_kind)}</dd>
              </div>
            )}
            {evidence.data.result?.engine && (
              <div>
                <dt className="inline">Engine </dt>
                <dd className="inline">
                  {evidence.data.result.engine}
                  {" · "}
                  {evidence.data.result.engine_version ?? "version unavailable"}
                  {evidence.data.result.language && " · " + evidence.data.result.language}
                </dd>
              </div>
            )}
            {evidence.data.evidence.observed_at && (
              <div>
                <dt className="inline">
                  {evidence.data.evidence.source === "stored_finding"
                    ? "Scan completed "
                    : "Observed "}
                </dt>
                <dd className="inline">
                  {new Date(evidence.data.evidence.observed_at).toLocaleString()}
                </dd>
              </div>
            )}
            {evidence.data.result?.evidence_ref && (
              <div>
                <dt>Evidence reference</dt>
                <dd className="break-all font-mono">{evidence.data.result.evidence_ref}</dd>
              </div>
            )}
          </dl>
          {evidence.data.result?.limitations.map((limitation) => (
            <p key={limitation}>{limitation}</p>
          ))}
        </>
      )}
    </section>
  );
}

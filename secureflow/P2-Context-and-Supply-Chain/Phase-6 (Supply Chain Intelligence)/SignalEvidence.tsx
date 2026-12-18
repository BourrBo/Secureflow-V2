import { useQuery } from "@tanstack/react-query";
import { request } from "@/lib/api";

type Signal = {
  kind: string;
  product: string;
  classification: string;
  source_id: string;
  source_at: string;
  observed_at: string;
  snapshot_expires_at: string;
  freshness: string;
  rule_version: string;
  evidence: string;
  evidence_refs: string[];
  limitations: string[];
  source_url: string;
};

type Response = {
  signals: Signal[];
  truncated: boolean;
  coverage_state?: string;
  source_coverage?: Record<string, string>;
  inventory_coverage_gaps?: Record<string, number>;
  producer_coverage: {
    state: string;
    unsupported_products?: number;
    stale?: number;
    conflicting?: number;
  };
  legacy_coverage: string;
  osv_malicious_coverage?: { state: string; uncomparable_range_inputs?: number };
  license_policy_coverage?: { state: string; unknown_products?: number };
};

const label = (value: string) => value.replaceAll("_", " ");
const sourceLabels: Record<string, string> = {
  legacy_curated_record: "Curated signals",
  approved_spdx_policy: "Licence policy",
  osv_malicious: "OSV malicious-package feed",
};

function notExpired(expiresAt: string, now: number): boolean {
  const expiry = Date.parse(expiresAt);
  return (
    expiry > now || (expiry === now && /\.\d{3}\d*[1-9]\d*(?:Z|[+-]\d{2}:\d{2})$/.test(expiresAt))
  );
}

export function SignalEvidence({
  project,
  scan,
  digest,
}: {
  project: string;
  scan: number;
  digest: string;
}) {
  const evidence = useQuery({
    queryKey: ["p2-signals", project, scan, digest],
    retry: false,
    refetchInterval: 30_000,
    queryFn: ({ signal }) =>
      request<Response>(
        "/api/p2/v1/projects/" + project + "/scans/" + scan + "/sboms/" + digest + "/signals",
        { signal },
      ),
  });
  const now = Date.now();
  const current =
    evidence.data?.signals.filter((item) => notExpired(item.snapshot_expires_at, now)) ?? [];
  return (
    <section
      aria-label="Supply-chain signal evidence"
      className="mt-4 space-y-2 border-t pt-3 text-sm"
    >
      {evidence.isLoading && <p role="status">Loading supply-chain signals…</p>}
      {evidence.isError && <p role="status">Supply-chain signal evidence is unavailable.</p>}
      {evidence.data && !evidence.isError && (
        <>
          {evidence.data.coverage_state === "partial" && (
            <p role="status">Signal evaluation is partial.</p>
          )}
          {evidence.data.coverage_state === "unavailable" && (
            <p role="status">Signal evaluation is unavailable.</p>
          )}
          {Object.entries(evidence.data.source_coverage ?? {}).map(
            ([source, state]) =>
              state === "unavailable" && <p key={source}>{sourceLabels[source]} is unavailable.</p>,
          )}
          {!!Object.keys(evidence.data.inventory_coverage_gaps ?? {}).length && (
            <p>Some SBOM package identities or releases could not be evaluated.</p>
          )}
          {evidence.data.producer_coverage.state !== "evaluated" && (
            <p role="status">
              Observation coverage is {label(evidence.data.producer_coverage.state)}.
            </p>
          )}
          {evidence.data.legacy_coverage === "unavailable" && (
            <p>Legacy signal evidence is unavailable.</p>
          )}
          {evidence.data.osv_malicious_coverage?.state === "partial" && (
            <p role="status">OSV malicious-package evaluation is partial.</p>
          )}
          {!!evidence.data.osv_malicious_coverage?.uncomparable_range_inputs && (
            <p>Some installed versions could not be compared with an OSV range.</p>
          )}
          {!!evidence.data.license_policy_coverage?.unknown_products && (
            <p>Some packages lack assessable SPDX licence declarations.</p>
          )}
          {!!evidence.data.producer_coverage.unsupported_products && (
            <p>Some package identities are unsupported.</p>
          )}
          {!!evidence.data.producer_coverage.stale && (
            <p>Stale source observations were withheld.</p>
          )}
          {!!evidence.data.producer_coverage.conflicting && (
            <p>Conflicting source observations were withheld.</p>
          )}
          {current.length !== evidence.data.signals.length && <p>Expired signals were withheld.</p>}
          {!current.length && evidence.data.coverage_state !== "unavailable" && (
            <p>No current signals in the available evidence.</p>
          )}
          {evidence.data.truncated && <p>Some results exceed this view’s limits.</p>}
          <ul className="space-y-3">
            {current.map((item) => (
              <li
                key={item.product + "|" + item.kind + "|" + item.source_url}
                className="rounded-md border p-3"
              >
                <p className="font-medium">
                  {label(item.kind)} ·{" "}
                  {item.classification === "candidate"
                    ? "Unconfirmed candidate"
                    : label(item.classification)}
                </p>
                <p className="break-all">{item.product}</p>
                <p>{item.evidence}</p>
                <dl className="mt-1 text-muted-foreground">
                  <dt>Source</dt>
                  <dd className="break-all">
                    {item.source_id} · {item.source_url}
                  </dd>
                  <dt>Source timestamp and observation</dt>
                  <dd>
                    {new Date(item.source_at).toLocaleString()} ·{" "}
                    {new Date(item.observed_at).toLocaleString()}
                  </dd>
                  <dt>Freshness and rule</dt>
                  <dd>
                    {label(item.freshness)} · expires{" "}
                    {new Date(item.snapshot_expires_at).toLocaleString()} · {item.rule_version}
                  </dd>
                  <dt>Evidence references</dt>
                  <dd className="break-all font-mono">{item.evidence_refs.join(" · ")}</dd>
                </dl>
                {item.limitations.map((limit) => (
                  <p key={limit}>{limit}</p>
                ))}
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}

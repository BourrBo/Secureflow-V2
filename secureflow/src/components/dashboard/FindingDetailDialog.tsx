import { useEffect, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import { FindingSeverityBadge, PriorityBadge, StatusBadge } from "./primitives";
import {
  priorityTooltip,
  redactedMatch,
  secretTypeLabel,
  iacCategory,
  normalizeFinding,
  normalizeStatus,
  scannerLabel,
  FINDING_STATUSES,
  type Finding,
  type FindingStatusKey,
} from "@/lib/security";
import { api } from "@/lib/api";
import { ExternalLink, Copy, Loader2 } from "lucide-react";

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
        {title}
      </div>
      <div className="mt-1.5 text-[13px] leading-relaxed text-foreground">{children}</div>
    </div>
  );
}


/**
 * Secondary metadata lives here rather than in extra table columns. Only the
 * fields that are meaningful for the finding's scanner — and actually
 * populated — are listed; nothing is invented.
 */
function metaFields(f: Finding): Array<{ label: string; value: string }> {
  const out: Array<{ label: string; value: string }> = [];
  const add = (label: string, value?: string | number | null) => {
    if (value !== null && value !== undefined && String(value) !== "") {
      out.push({ label, value: String(value) });
    }
  };

  add("Scanner", f.moduleLabel);
  add("Project", f.project !== "—" ? f.project : "");
  add("Scan", f.scanId ? `#${f.scanId}` : "");

  if (f.module === "sca" || f.module === "container") {
    add("Ecosystem", f.ecosystem);
    add("Installed version", f.installedVersion);
    add("Fixed version", f.fixedVersion);
    add("CVE", f.cve);
    add("CVSS", f.cvss);
    add("EPSS", f.epssScore);
    add("EPSS percentile", f.epssPercentile);
    add("CISA KEV", f.kevStatus === "listed" ? "Known exploited in the wild" : f.kevStatus === "not_listed" ? "Not listed" : "Unavailable");
    add("KEV date added", f.kevDateAdded);
    add("KEV remediation due", f.kevDueDate);
    add("Known ransomware use", f.kevKnownRansomwareUse);
  } else if (f.module === "secrets") {
    add("Secret type", secretTypeLabel(f.rule));
    add("Detection", f.rule === "entropy-generic" ? "Entropy" : "Pattern match");
    add("Redacted match", redactedMatch(f.description));
    add("File · line", f.location);
  } else if (f.module === "iac") {
    add("Check ID / rule", f.rule);
    add("Category", f.file ? iacCategory(f.file) : "");
    add("File · line", f.location);
  } else if (f.module === "apk" || f.module === "exe") {
    add("Rule", f.rule);
    add("Location", f.file);
    add(f.module === "apk" ? "Component" : "Section / import", f.affectedPath);
  } else if (f.module === "dast") {
    add("Target", f.file);
    add("Rule", f.rule);
  } else {
    add("Rule", f.rule);
    add("File · line", f.location);
  }

  add("CWE", f.cwe);
  add("OWASP", f.owasp);
  add("Status", f.status);
  return out;
}

export function FindingDetailDialog({
  finding,
  onOpenChange,
}: {
  finding: Finding | null;
  onOpenChange: (open: boolean) => void;
}) {
  const queryClient = useQueryClient();
  const [override, setOverride] = useState<Finding | null>(null);
  const [loadingCanonical, setLoadingCanonical] = useState(false);

  // A newly opened row always starts from its own data — never the previously
  // inspected finding's canonical swap.
  useEffect(() => {
    setOverride(null);
  }, [finding?.id]);

  const active = override ?? finding;
  const isDuplicate = Boolean(active?.duplicateOf);

  const duplicates = useQuery({
    queryKey: ["finding-duplicates", active?.id],
    // Lazy: only while this dialog is actually open for a canonical finding
    // that the backend says has other detections.
    enabled: Boolean(active && !isDuplicate && active.duplicateCount > 0),
    queryFn: async () => {
      const r = await api.listFindingDuplicates(active!.id);
      return (r?.duplicates ?? []).map(normalizeFinding);
    },
    staleTime: 60_000,
  });

  async function openCanonical(id: string) {
    setLoadingCanonical(true);
    try {
      const raw = await api.getFinding(id);
      setOverride(normalizeFinding(raw, 0));
    } catch (e) {
      toast.error("Could not open the canonical finding", {
        description: e instanceof Error ? e.message : "Unexpected error.",
      });
    } finally {
      setLoadingCanonical(false);
    }
  }

  return (
    <Dialog open={finding !== null} onOpenChange={onOpenChange}>
      <DialogContent className="max-h-[85vh] max-w-3xl overflow-y-auto">
        {active && (
          <>
            <DialogHeader>
              <DialogTitle className="pr-8 font-display text-base leading-snug">
                {active.title}
              </DialogTitle>
              <DialogDescription asChild>
                <div className="flex flex-wrap items-center gap-2 pt-1 font-mono text-[11px] text-muted-foreground">
                  <FindingSeverityBadge severity={active.severity} status={active.status} />
                  <span className="flex items-center gap-1.5">
                    <span className="uppercase tracking-[0.14em] text-[10px]">Priority</span>
                    <PriorityBadge
                      score={active.priorityScore}
                      level={active.priorityRiskLevel}
                      tooltip={
                        active.priorityScore === null && !active.priorityRiskLevel
                          ? "No priority data available"
                          : priorityTooltip(active.priorityBasis)
                      }
                    />
                  </span>
                  <span>{active.moduleLabel}</span>
                  {active.location && <span>· {active.location}</span>}
                  {active.cwe && <span>· {active.cwe}</span>}
                  {active.owasp && <span>· {active.owasp}</span>}
                </div>
              </DialogDescription>
            </DialogHeader>

            <div className="space-y-5">
              <div className="rounded-lg border border-border/60 bg-secondary/20 p-3">
                <div className="flex items-baseline justify-between gap-3">
                  <div className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
                    SecureFlow risk · v{active.riskScoreVersion || "—"}
                  </div>
                  <div className="font-mono text-lg font-semibold text-foreground">
                    {active.riskScore === null ? "—" : `${active.riskScore}/100`}
                  </div>
                </div>
                <p className="mt-1 text-xs text-muted-foreground">
                  Evidence-based ranking from severity, CVSS, EPSS and CISA KEV. This score is not a breach probability.
                </p>
                {active.riskScore !== null && (
                  <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 font-mono text-[10px] text-muted-foreground">
                    {Object.entries(active.riskFactors).map(([key, value]) => (
                      <span key={key}>{key.replaceAll("_", " ")}: {value === null ? "unknown" : value === true ? "listed" : value === false ? "not listed" : value}</span>
                    ))}
                  </div>
                )}
              </div>
              <div className="grid grid-cols-2 gap-x-4 gap-y-3 rounded-lg border border-border/60 bg-secondary/20 p-3 sm:grid-cols-3">
                {metaFields(active).map((m) => (
                  <div key={m.label}>
                    <div className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
                      {m.label}
                    </div>
                    <div className="mt-0.5 break-all font-mono text-[12px] text-foreground">
                      {m.value}
                    </div>
                  </div>
                ))}
              </div>

              {isDuplicate ? (
                <div className="rounded-lg border border-border/60 bg-secondary/20 p-3">
                  <div className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
                    Duplicate detection
                  </div>
                  <p className="mt-1.5 text-[13px] leading-relaxed text-foreground">
                    This is a duplicate detection — status, owner, and notes are managed on finding
                    #{active.duplicateOf}.
                  </p>
                  <Button
                    variant="outline"
                    size="sm"
                    className="mt-2.5 h-7 text-[11px]"
                    disabled={loadingCanonical}
                    onClick={() => openCanonical(active.duplicateOf!)}
                  >
                    {loadingCanonical && <Loader2 className="h-3 w-3 animate-spin" />}
                    Open finding #{active.duplicateOf}
                  </Button>
                </div>
              ) : (
                <>
                  <TriagePanel
                    key={active.id}
                    finding={active}
                    onSaved={(updated) => {
                      setOverride(updated);
                      queryClient.invalidateQueries({ queryKey: ["findings-page"] });
                      queryClient.invalidateQueries({ queryKey: ["findings"] });
                    }}
                  />
                  {active.cve && active.cve !== "N/A" && active.raw.project_id != null && (
                    <VexPanel key={`vex-${active.id}`} finding={active} projectId={active.raw.project_id} />
                  )}
                </>
              )}

              {!isDuplicate && active.duplicateCount > 0 && (
                <Section title="Also detected">
                  {duplicates.isLoading ? (
                    <span className="font-mono text-[11px] text-muted-foreground">Loading…</span>
                  ) : duplicates.error ? (
                    <span className="font-mono text-[11px] text-muted-foreground">
                      Could not load other detections.
                    </span>
                  ) : (
                    <ul className="space-y-1.5">
                      {(duplicates.data ?? []).map((d) => (
                        <li
                          key={d.id}
                          className="flex items-center gap-2 rounded-md border border-border/60 bg-secondary/20 px-2.5 py-1.5 font-mono text-[11px] text-muted-foreground"
                        >
                          <Copy className="h-3 w-3 shrink-0" />
                          <span className="text-foreground">
                            {scannerLabel(String(d.raw.scan_type ?? "")) !== "Scanner"
                              ? `${scannerLabel(String(d.raw.scan_type ?? ""))} scan`
                              : `${d.moduleLabel} scan`}
                          </span>
                          <span>
                            —{" "}
                            {(() => {
                              const raw = d.raw.scan_started_at ?? d.raw.created_at;
                              const dt = raw ? new Date(String(raw)) : null;
                              return dt && !Number.isNaN(dt.getTime())
                                ? dt.toLocaleDateString(undefined, {
                                    month: "short",
                                    day: "numeric",
                                  })
                                : "unknown date";
                            })()}
                          </span>
                          <span className="ml-auto">#{d.id}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </Section>
              )}



              {active.description && <Section title="Description">{active.description}</Section>}

              {active.recommendation && (
                <Section title="Recommendation">{active.recommendation}</Section>
              )}

              {active.iso && (
                <Section title="ISO 27001">
                  <span className="font-mono text-[12px] text-accent">{active.iso.control}</span>
                  {active.iso.name && <span> — {active.iso.name}</span>}
                  {active.iso.description && (
                    <p className="mt-1 text-[12px] text-muted-foreground">
                      {active.iso.description}
                    </p>
                  )}
                </Section>
              )}

              {active.codeContext.length > 0 && (
                <Section title="Code context">
                  <pre className="overflow-x-auto rounded-lg border border-border/60 bg-secondary/20 py-2 font-mono text-[12px] leading-[1.55]">
                    {active.codeContext.map((l, i) => (
                      <div
                        key={i}
                        className={`flex gap-3 px-3 ${
                          l.highlight ? "bg-critical/10 text-critical" : "text-muted-foreground"
                        }`}
                      >
                        <span className="w-10 shrink-0 select-none text-right opacity-60 tabular-nums">
                          {l.ln ?? ""}
                        </span>
                        <span className="whitespace-pre">{l.code}</span>
                      </div>
                    ))}
                  </pre>
                </Section>
              )}

              {active.references.length > 0 && (
                <Section title="References">
                  <ul className="space-y-1">
                    {active.references.map((r) => (
                      <li key={r}>
                        <a
                          href={r}
                          target="_blank"
                          rel="noreferrer noopener"
                          className="inline-flex items-center gap-1 break-all text-[12px] text-accent hover:underline"
                        >
                          {r}
                          <ExternalLink className="h-3 w-3 shrink-0" />
                        </a>
                      </li>
                    ))}
                  </ul>
                </Section>
              )}
            </div>
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}

const VEX_JUSTIFICATIONS = [
  "code_not_present", "code_not_reachable", "requires_configuration", "requires_dependency",
  "requires_environment", "protected_by_compiler", "protected_at_runtime",
  "protected_at_perimeter", "protected_by_mitigating_control",
] as const;

function VexPanel({ finding, projectId }: { finding: Finding; projectId: string | number }) {
  const queryClient = useQueryClient();
  const [status, setStatus] = useState<"affected" | "not_affected" | "under_investigation" | "fixed">("under_investigation");
  const [justification, setJustification] = useState<string>("");
  const [statement, setStatement] = useState("");
  const vex = useQuery({
    queryKey: ["finding-vex-history", finding.id],
    queryFn: () => api.listFindingVexHistory(finding.id),
    enabled: Boolean(finding.id),
  });
  const history = vex.data?.statements ?? [];
  const current = history.find((item) => !item.superseded_at) ?? history[0];
  const save = useMutation({
    mutationFn: () => api.saveVexStatement(finding.id, {
      status,
      ...(status === "not_affected" ? { justification } : {}),
      statement: statement.trim(),
    }),
    onSuccess: async () => {
      await Promise.all([
        queryClient.invalidateQueries({ queryKey: ["finding-vex-history", finding.id] }),
        queryClient.invalidateQueries({ queryKey: ["project-vex", String(projectId)] }),
      ]);
      setStatement("");
      toast.success("VEX statement saved to the audit history");
    },
    onError: (error) => toast.error("Could not save VEX statement", {
      description: error instanceof Error ? error.message : undefined,
    }),
  });

  return (
    <div className="rounded-lg border border-border/60 bg-secondary/20 p-3">
      <div className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">Vulnerability status · {finding.cve}</div>
      {current && (
        <div className="mt-2 rounded-md border border-border/60 bg-background/60 p-2.5">
          <div className="text-xs font-medium">Current assertion: {current.status.replaceAll("_", " ")}</div>
          {current.justification && <div className="mt-1 text-[11px] text-muted-foreground">Reason: {current.justification.replaceAll("_", " ")}</div>}
          <p className="mt-1 text-[11px] leading-relaxed text-muted-foreground">{current.statement}</p>
          <div className="mt-1 font-mono text-[9px] text-muted-foreground">Saved {new Date(current.created_at).toLocaleString()} · prior statements retained</div>
        </div>
      )}
      {history.length > 1 && (
        <details className="mt-2 rounded-md border border-border/60 bg-background/40 p-2.5">
          <summary className="cursor-pointer text-[11px] text-muted-foreground">Earlier assertions ({history.length - 1})</summary>
          <ol className="mt-2 space-y-2">
            {history.filter((item) => item.id !== current?.id).map((item) => (
              <li key={item.id} className="border-l border-border pl-2.5">
                <div className="text-[11px] font-medium">{item.status.replaceAll("_", " ")} · {new Date(item.created_at).toLocaleString()}</div>
                <p className="mt-0.5 text-[10px] text-muted-foreground">{item.statement}</p>
              </li>
            ))}
          </ol>
        </details>
      )}
      {vex.error && <p className="mt-2 text-[11px] text-warning">Could not load the existing assertion.</p>}
      <div className="mt-3 grid gap-2 sm:grid-cols-2">
        <label className="space-y-1 text-[10px] text-muted-foreground">
          <span>Status</span>
          <select value={status} onChange={(event) => setStatus(event.target.value as typeof status)} className="w-full rounded-md border border-border bg-background px-2 py-2 text-[11px] text-foreground">
            <option value="affected">Affected</option>
            <option value="not_affected">Not affected</option>
            <option value="under_investigation">Under investigation</option>
            <option value="fixed">Fixed</option>
          </select>
        </label>
        {status === "not_affected" && (
          <label className="space-y-1 text-[10px] text-muted-foreground">
            <span>CycloneDX justification</span>
            <select value={justification} onChange={(event) => setJustification(event.target.value)} className="w-full rounded-md border border-border bg-background px-2 py-2 text-[11px] text-foreground">
              <option value="">Choose a reason</option>
              {VEX_JUSTIFICATIONS.map((value) => <option key={value} value={value}>{value.replaceAll("_", " ")}</option>)}
            </select>
          </label>
        )}
        <label className="space-y-1 text-[10px] text-muted-foreground sm:col-span-2">
          <span>Evidence and rationale</span>
          <Textarea value={statement} onChange={(event) => setStatement(event.target.value)} maxLength={4000} rows={3} placeholder="Describe the review evidence and product context for this status." />
        </label>
      </div>
      <div className="mt-2 flex items-center justify-between gap-3">
        <p className="text-[10px] leading-relaxed text-muted-foreground">A VEX assertion records a reviewer’s assessment; it does not perform reachability analysis.</p>
        <Button size="sm" variant="outline" disabled={save.isPending || statement.trim().length < 3 || (status === "not_affected" && !justification)} onClick={() => save.mutate()}>
          {save.isPending ? <Loader2 className="h-3 w-3 animate-spin" /> : null} Save assertion
        </Button>
      </div>
    </div>
  );
}

/**
 * Lifecycle triage. Only rendered for canonical findings — the backend
 * rejects a PATCH against a duplicate row, and the duplicate notice above
 * routes the reviewer to the canonical finding instead.
 */
function TriagePanel({
  finding,
  onSaved,
}: {
  finding: Finding;
  onSaved: (updated: Finding) => void;
}) {
  const [status, setStatus] = useState<FindingStatusKey>(normalizeStatus(finding.status));
  const [owner, setOwner] = useState(finding.owner);
  const [notes, setNotes] = useState(finding.notes);
  const [saving, setSaving] = useState(false);

  const dirty =
    status !== normalizeStatus(finding.status) ||
    owner !== finding.owner ||
    notes !== finding.notes;

  // Dismissing a finding must leave an audit trail: why was it a false positive?
  const missingReason = status === "False Positive" && (notes ?? "").trim().length < 3;

  async function save() {
    setSaving(true);
    try {
      const updated = await api.updateFinding(finding.id, { status, owner, notes });
      onSaved(normalizeFinding(updated, 0));
      toast.success(`Finding #${finding.id} updated`);
    } catch (e) {
      toast.error("Could not update finding", {
        description: e instanceof Error ? e.message : "Unexpected error.",
      });
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="rounded-lg border border-border/60 bg-secondary/20 p-3">
      <div className="flex items-center justify-between gap-3">
        <div className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
          Triage
        </div>
        <StatusBadge status={status} />
      </div>

      <div className="mt-3 grid gap-3 sm:grid-cols-2">
        <div>
          <label className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground">
            Status
          </label>
          <div className="mt-1.5 flex flex-wrap items-center gap-1 rounded-lg border border-border/70 bg-background/40 p-1">
            {FINDING_STATUSES.map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => setStatus(s)}
                className={`rounded-md px-2.5 py-1 font-mono text-[10px] uppercase tracking-[0.12em] transition-colors ${
                  status === s
                    ? "bg-secondary text-foreground"
                    : "text-muted-foreground hover:text-foreground"
                }`}
              >
                {s}
              </button>
            ))}
          </div>
          {status === "False Positive" && (
            <p className="mt-1.5 text-[11px] leading-snug text-muted-foreground">
              Excluded from risk counts, reports, compliance gaps and the CI gate. Future scans that
              detect the same finding stay marked as a false positive.
            </p>
          )}
        </div>
        <div>
          <label
            htmlFor="finding-owner"
            className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground"
          >
            Owner
          </label>
          <Input
            id="finding-owner"
            value={owner}
            onChange={(e) => setOwner(e.target.value)}
            placeholder="Who owns remediation?"
            className="mt-1.5 h-9 text-[13px]"
          />
        </div>
      </div>

      <div className="mt-3">
        <label
          htmlFor="finding-notes"
          className="font-mono text-[10px] uppercase tracking-[0.14em] text-muted-foreground"
        >
          Notes
        </label>
        <Textarea
          id="finding-notes"
          value={notes}
          onChange={(e) => setNotes(e.target.value)}
          placeholder={
            status === "False Positive"
              ? "Required — why is this a false positive?"
              : "Triage rationale, ticket link, compensating control…"
          }
          className="mt-1.5 min-h-[72px] text-[13px]"
        />
      </div>

      <div className="mt-3 flex justify-end">
        <Button
          size="sm"
          className="h-8 text-[12px]"
          disabled={saving || !dirty || missingReason}
          title={missingReason ? "Add a note explaining why this is a false positive" : undefined}
          onClick={save}
        >
          {saving && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
          Save
        </Button>
      </div>
    </div>
  );
}

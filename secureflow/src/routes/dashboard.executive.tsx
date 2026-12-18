import { useMemo, useState } from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import {
  AlertTriangle,
  Bug,
  FolderKanban,
  Network,
  ShieldAlert,
  ShieldCheck,
  TimerOff,
} from "lucide-react";
import { api } from "@/lib/api";
import { normalizeExecutiveTrend } from "@/lib/executive";
import { readStoredOrgId, writeStoredOrgId } from "@/lib/organization";
import { PageHeader, Panel, StatCard, ErrorState, EmptyState } from "@/components/dashboard/primitives";
import { Skeleton } from "@/components/ui/skeleton";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Button } from "@/components/ui/button";

export const Route = createFileRoute("/dashboard/executive")({
  component: ExecutiveDashboard,
});

function ExecutiveDashboard() {
  const [organizationId, setOrganizationId] = useState<number | null>(() => readStoredOrgId());
  const [projectId, setProjectId] = useState<string | undefined>(undefined);

  const organizations = useQuery({
    queryKey: ["executive-organizations"],
    queryFn: async () => (await api.listMyOrganizations()).organizations,
  });
  const projects = useQuery({
    queryKey: ["executive-projects"],
    queryFn: async () => {
      const response = await api.listProjects();
      return Array.isArray(response) ? response : response.projects;
    },
  });
  const summary = useQuery({
    queryKey: ["executive-summary", organizationId, projectId],
    queryFn: () => api.getExecutiveSummary(projectId, organizationId ?? undefined),
  });
  const criticalFindings = useQuery({
    queryKey: ["executive-critical-findings", projectId],
    queryFn: () =>
      api.listFindings({
        project_id: projectId,
        severity: "CRITICAL",
        status: "Open",
        limit: 10,
      }),
  });
  const highFindings = useQuery({
    queryKey: ["executive-high-findings", projectId],
    queryFn: () =>
      api.listFindings({
        project_id: projectId,
        severity: "HIGH",
        status: "Open",
        limit: 10,
      }),
  });

  const trend = useMemo(
    () => normalizeExecutiveTrend(summary.data?.trend ?? []),
    [summary.data],
  );
  const criticalRows = Array.isArray(criticalFindings.data)
    ? criticalFindings.data
    : (criticalFindings.data?.findings ?? []);
  const highRows = Array.isArray(highFindings.data)
    ? highFindings.data
    : (highFindings.data?.findings ?? []);

  function selectOrganization(value: string) {
    if (value === "all") {
      setOrganizationId(null);
      writeStoredOrgId(null);
      return;
    }
    const id = Number(value);
    setOrganizationId(Number.isInteger(id) ? id : null);
    writeStoredOrgId(Number.isInteger(id) ? id : null);
  }

  if (summary.error) {
    return (
      <>
        <PageHeader eyebrow="Executive" title="CISO dashboard" description="Evidence-backed security posture." />
        <ErrorState error={summary.error} />
      </>
    );
  }

  return (
    <>
      <PageHeader
        eyebrow="Executive"
        title="CISO dashboard"
        description="Authorized risk evidence from existing projects, scans, findings, and lifecycle status."
      />

      <div className="mb-5 flex flex-wrap gap-3">
        <div className="w-full max-w-xs">
          <label className="mb-1 block text-[11px] font-medium text-muted-foreground">Organization</label>
          <Select value={organizationId ? String(organizationId) : "all"} onValueChange={selectOrganization}>
            <SelectTrigger><SelectValue placeholder="All organizations" /></SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All organizations</SelectItem>
              {(organizations.data ?? []).map((organization) => (
                <SelectItem key={organization.id} value={String(organization.id)}>
                  {organization.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
        <div className="w-full max-w-xs">
          <label className="mb-1 block text-[11px] font-medium text-muted-foreground">Project</label>
          <Select
            value={projectId ?? "all"}
            onValueChange={(value) => setProjectId(value === "all" ? undefined : value)}
          >
            <SelectTrigger><SelectValue placeholder="All projects" /></SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All projects</SelectItem>
              {(projects.data ?? []).map((project) => (
                <SelectItem key={project.id} value={String(project.id)}>{project.name ?? `Project ${project.id}`}</SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      {summary.data?.organization_filter && organizationId !== null && (
        <p className="mb-4 text-[12px] text-muted-foreground">{summary.data.organization_filter}</p>
      )}

      {summary.isLoading ? (
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-4">
          {Array.from({ length: 4 }).map((_, index) => <Skeleton key={index} className="h-28 rounded-xl" />)}
        </div>
      ) : (
        <div className="grid gap-3 md:grid-cols-2 lg:grid-cols-4">
          <StatCard label="Critical findings" value={summary.data?.critical_findings ?? "—"} tone="critical" icon={ShieldAlert} />
          <StatCard label="High findings" value={summary.data?.high_findings ?? "—"} tone="warning" icon={AlertTriangle} />
          <StatCard
            label="Highest priority score"
            value={summary.data?.priority.available ? (summary.data.priority.highest_score ?? "—") : "Unavailable"}
            tone="info"
            icon={Bug}
          />
          <StatCard label="Completed scan history" value={trend.length} tone="info" icon={ShieldCheck} />
        </div>
      )}

      <div className="mt-5 grid gap-5 lg:grid-cols-2">
        <Panel title="Known exploited vulnerabilities" description="No KEV source is stored in current finding data">
          <div className="py-6 text-center text-sm text-muted-foreground">Unavailable — KEV data is not ingested.</div>
        </Panel>
        <Panel title="Internet-exposed assets" description="No verified exposure classification is stored">
          <div className="py-6 text-center text-sm text-muted-foreground">Unavailable — exposure inventory or classification is missing.</div>
        </Panel>
        <Panel title="Evidence-backed attack paths" description="Requires stored graph evidence">
          <EmptyState icon={Network} title="Unavailable" description="No attack-path or graph data exists in the current backend data model." />
        </Panel>
        <Panel title="Remediation SLA" description="Requires finding due dates and policy data">
          <EmptyState icon={TimerOff} title="Unavailable" description="No due dates or SLA policy data are stored for findings." />
        </Panel>
      </div>

      <div className="mt-5 grid gap-5 lg:grid-cols-2">
        <Panel title="Critical findings" description="Open findings from the selected project scope">
          {criticalFindings.isLoading ? <Skeleton className="h-32 w-full" /> : criticalRows.length === 0 ? (
            <EmptyState icon={ShieldCheck} title="No open critical findings" description="No matching finding rows were returned." />
          ) : (
            <div className="space-y-2">
              {criticalRows.slice(0, 10).map((finding) => (
                <Link
                  key={finding.id}
                  to="/dashboard/findings"
                  search={{ q: String(finding.id ?? ""), project_id: projectId, scan_id: undefined }}
                  className="block rounded-lg border border-border/60 p-3 text-sm hover:bg-secondary/40"
                >
                  <span className="font-medium">{finding.title ?? `Finding ${finding.id}`}</span>
                  {finding.project_name && <span className="ml-2 text-muted-foreground">{finding.project_name}</span>}
                </Link>
              ))}
            </div>
          )}
        </Panel>
        <Panel title="High findings" description="Open findings from the selected project scope">
          {highFindings.isLoading ? <Skeleton className="h-32 w-full" /> : highRows.length === 0 ? (
            <EmptyState icon={ShieldCheck} title="No open high findings" description="No matching finding rows were returned." />
          ) : (
            <div className="space-y-2">
              {highRows.slice(0, 10).map((finding) => (
                <Link
                  key={finding.id}
                  to="/dashboard/findings"
                  search={{ q: String(finding.id ?? ""), project_id: projectId, scan_id: undefined }}
                  className="block rounded-lg border border-border/60 p-3 text-sm hover:bg-secondary/40"
                >
                  <span className="font-medium">{finding.title ?? `Finding ${finding.id}`}</span>
                  {finding.project_name && <span className="ml-2 text-muted-foreground">{finding.project_name}</span>}
                </Link>
              ))}
            </div>
          )}
        </Panel>
      </div>

      <div className="mt-5">
        <Panel title="Reliable scan history" description="Completed or failed scan timestamps and finding counts; not a finding lifecycle trend">
          {trend.length === 0 ? (
            <EmptyState icon={FolderKanban} title="No completed scan history" description="Run a completed scan to populate this view." />
          ) : (
            <div className="space-y-2">
              {trend.slice(-12).reverse().map((point) => (
                <div key={point.date} className="flex items-center justify-between rounded-lg border border-border/60 px-3 py-2 text-sm">
                  <span>{point.date}</span>
                  <span className="text-muted-foreground">{point.critical} critical · {point.high} high · {point.findings} findings</span>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>

      <div className="mt-5">
        <Button asChild variant="outline">
          <Link to="/dashboard/findings" search={{ q: "", project_id: projectId, scan_id: undefined }}>
            Open findings evidence
          </Link>
        </Button>
      </div>
    </>
  );
}

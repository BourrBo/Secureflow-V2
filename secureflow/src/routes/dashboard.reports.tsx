import { useState } from "react";
import { createFileRoute, Link } from "@tanstack/react-router";
import { useQuery } from "@tanstack/react-query";
import { toast } from "sonner";
import { PageHeader, Panel, EmptyState, ErrorState } from "@/components/dashboard/primitives";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { projectsQuery } from "@/lib/queries";
import { api } from "@/lib/api";
import { reportFileName } from "@/lib/reportName";
import { normalizeScan } from "@/lib/security";
import { FileText, Download, FolderGit2, Loader2 } from "lucide-react";

export const Route = createFileRoute("/dashboard/reports")({ component: Reports });

function Reports() {
  const { data, isLoading, error } = useQuery(projectsQuery());
  const [busyId, setBusyId] = useState<string | null>(null);

  async function download(projectId: string, projectName: string) {
    setBusyId(`${projectId}:pdf`);
    try {
      const r = await api.getProjectScans(projectId);
      const raw = Array.isArray(r) ? r : (r?.scans ?? []);
      const list = raw.map(normalizeScan);
      const completed = list
        .filter((s) => s.status.toLowerCase() === "completed")
        .sort((a, b) => (b.at?.getTime() ?? 0) - (a.at?.getTime() ?? 0));
      const latest = completed[0];
      if (!latest) {
        toast.error("No completed scan to generate a report from — run a scan first");
        return;
      }
      const blob = await api.reportPdf(latest.id);
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      const row = raw.find((s) => String(s.id) === latest.id);
      a.download = reportFileName(projectName, String(row?.scan_type ?? row?.scanner ?? "scan"));
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toast.success("Report downloaded");
    } catch (e) {
      toast.error("Download failed", {
        description: e instanceof Error ? e.message : "Unexpected error.",
      });
    } finally {
      setBusyId(null);
    }
  }

  async function downloadSupply(projectId: string, projectName: string, format: "sbom" | "vex") {
    setBusyId(`${projectId}:${format}`);
    try {
      const blob = format === "sbom"
        ? await api.downloadProjectSbom(projectId)
        : await api.downloadProjectVex(projectId);
      const url = URL.createObjectURL(blob);
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = `secureflow-${projectName.replace(/[^a-z0-9-_]+/gi, "-")}-${format}.cdx.json`;
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      URL.revokeObjectURL(url);
      toast.success(`${format.toUpperCase()} downloaded`);
    } catch (e) {
      toast.error(`${format.toUpperCase()} export failed`, {
        description: e instanceof Error ? e.message : "Unexpected error.",
      });
    } finally {
      setBusyId(null);
    }
  }

  return (
    <>
      <PageHeader
        eyebrow="Workspace"
        title="Reports & exports"
        description="Export Trivy-derived CycloneDX SBOMs, reviewed VEX statements and scan reports."
        actions={
          <Button asChild variant="hero" size="sm">
            <Link to="/dashboard/projects">Choose a project</Link>
          </Button>
        }
      />
      <Panel title="Available exports" description="One export set per connected project">
        {error ? (
          <ErrorState error={error} />
        ) : isLoading ? (
          <div className="space-y-3">
            {Array.from({ length: 4 }).map((_, i) => (
              <Skeleton key={i} className="h-12 rounded-lg" />
            ))}
          </div>
        ) : (data?.length ?? 0) === 0 ? (
          <EmptyState
            icon={FolderGit2}
            title="Nothing to export yet"
            description="Connect a repository and run a scan — SBOMs and summary reports become available here."
          />
        ) : (
          <ul className="divide-y divide-border/60">
            {data!.map((p) => (
              <ProjectExportRow key={p.id} projectId={String(p.id)} projectName={p.name}
                branch={p.branch} scanCount={p.scans} busyId={busyId}
                onDownloadSupply={downloadSupply} onDownloadPdf={download} />
            ))}
          </ul>
        )}
      </Panel>
    </>
  );
}

function ProjectExportRow({
  projectId, projectName, branch, scanCount, busyId, onDownloadSupply, onDownloadPdf,
}: {
  projectId: string;
  projectName: string;
  branch?: string;
  scanCount?: number | null;
  busyId: string | null;
  onDownloadSupply: (projectId: string, projectName: string, format: "sbom" | "vex") => void;
  onDownloadPdf: (projectId: string, projectName: string) => void;
}) {
  const sbom = useQuery({
    queryKey: ["sbom-summary", projectId],
    queryFn: () => api.getProjectSbomSummary(projectId),
    staleTime: 30_000,
  });
  const name = projectName || `Project ${projectId}`;
  const inventory = sbom.isLoading
    ? "Checking latest SBOM…"
    : sbom.error
      ? "SBOM status unavailable"
      : sbom.data?.available
        ? `CycloneDX 1.7 · ${sbom.data.component_count ?? 0} components · ${sbom.data.vulnerability_count ?? 0} vulnerabilities · ${sbom.data.source_files?.filter((source) => source.sha256).length ?? 0} source files fingerprinted · generated ${new Date(sbom.data.generated_at!).toLocaleString()}`
        : "No SBOM yet · run an SCA or container scan";

  return (
    <li className="flex items-center gap-3 py-3 first:pt-0 last:pb-0">
      <div className="grid h-9 w-9 shrink-0 place-items-center rounded-lg bg-primary/10 text-primary ring-1 ring-primary/20">
        <FileText className="h-4 w-4" />
      </div>
      <div className="min-w-0 flex-1">
        <div className="truncate text-[13px] font-medium">Supply chain · {name}</div>
        <div className="mt-0.5 text-[11px] text-muted-foreground">
          {inventory}{branch ? ` · branch ${branch}` : ""}{scanCount != null ? ` · ${scanCount} scans` : ""}
        </div>
      </div>
      <div className="flex shrink-0 gap-1">
        {(["sbom", "vex"] as const).map((format) => (
          <Button key={format} variant="outline" size="sm"
            disabled={busyId !== null || !sbom.data?.available}
            title={!sbom.data?.available ? "Run an SCA or container scan to generate an SBOM before exporting" : undefined}
            onClick={() => onDownloadSupply(projectId, name, format)}>
            {busyId === `${projectId}:${format}` ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Download className="h-3.5 w-3.5" />}
            <span className="ml-1">{format.toUpperCase()}</span>
          </Button>
        ))}
        <Button variant="ghost" size="sm" disabled={busyId !== null}
          onClick={() => onDownloadPdf(projectId, name)}>
          {busyId === `${projectId}:pdf` ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <FileText className="h-3.5 w-3.5" />}
          <span className="ml-1">PDF</span>
        </Button>
      </div>
    </li>
  );
}

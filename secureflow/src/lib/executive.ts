export type ExecutiveTrendRow = {
  id: number;
  started_at?: string | null;
  finished_at?: string | null;
  status?: string | null;
  critical: number;
  high: number;
  findings: number;
};

export function normalizeExecutiveTrend(rows: ExecutiveTrendRow[]) {
  return rows
    .filter((row) => row.status === "completed")
    .map((row) => ({
      date:
        typeof (row.finished_at ?? row.started_at) === "string"
          ? new Date(row.finished_at ?? row.started_at!).toLocaleDateString()
          : `Scan ${row.id}`,
      critical: Number(row.critical ?? 0),
      high: Number(row.high ?? 0),
      findings: Number(row.findings ?? 0),
    }));
}

export function executiveUnavailableLabel(
  available: boolean,
  reason?: string,
): string {
  return available ? "" : reason ?? "Unavailable";
}

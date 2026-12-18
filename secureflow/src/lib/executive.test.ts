import { describe, expect, it } from "vitest";
import { executiveUnavailableLabel, normalizeExecutiveTrend } from "./executive";

describe("executive dashboard evidence helpers", () => {
  it("keeps unavailable metrics explicit instead of inventing zeros", () => {
    expect(executiveUnavailableLabel(false, "KEV data is not ingested")).toBe(
      "KEV data is not ingested",
    );
  });

  it("normalizes only completed scan history", () => {
    const trend = normalizeExecutiveTrend([
      {
        id: 1,
        status: "running",
        started_at: "2026-12-01T10:00:00Z",
        critical: 9,
        high: 9,
        findings: 20,
      },
      {
        id: 2,
        status: "completed",
        started_at: "2026-12-02T10:00:00Z",
        finished_at: "2026-12-02T10:05:00Z",
        critical: 2,
        high: 4,
        findings: 10,
      },
    ]);

    expect(trend).toHaveLength(1);
    expect(trend[0]).toMatchObject({ critical: 2, high: 4, findings: 10 });
  });

  it("handles an empty trend as an empty state", () => {
    expect(normalizeExecutiveTrend([])).toEqual([]);
  });
});

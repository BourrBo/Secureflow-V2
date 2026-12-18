import { describe, expect, it } from "vitest";
import { createPipelineSnippets } from "./pipelineSnippets";

describe("CI gate snippets", () => {
  it("send the dry-run flag and enforce the explicit blocked result", () => {
    const snippets = createPipelineSnippets("https://secureflow.example");

    for (const snippet of Object.values(snippets)) {
      expect(snippet).toContain("--argjson dry_run");
      expect(snippet).toContain("if has(\"blocked\") then (.blocked != false)");
      expect(snippet).toContain("/api/gate/evaluate");
    }

    expect(snippets.github).toContain("SECUREFLOW_DRY_RUN: \"false\"");
    expect(snippets.jenkins).toContain("pipeline:\"jenkins\"");
    expect(snippets.gitlab).toContain("SECUREFLOW_DRY_RUN: \"false\"");
  });
});

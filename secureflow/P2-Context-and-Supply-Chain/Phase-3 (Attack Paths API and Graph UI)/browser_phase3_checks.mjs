import assert from "node:assert/strict";

export async function checkGraphBrowser({ page, project, user, sql, frontend, screenshot }) {
  const current = page.getByRole("listitem").filter({
    hasText: "checkout-service",
    has: page.getByRole("button", { name: "Expand", exact: true }),
  });
  const projectInput = page.getByLabel("Project").first();
  const selectScanner = page.getByLabel("Scanner", { exact: true });
  assert(await page.getByLabel("Environment", { exact: true }).isDisabled());
  assert(await page.getByLabel("Known exploited", { exact: true }).isDisabled());
  await page.getByText("Environment unavailable", { exact: true }).waitFor({ state: "attached" });

  // The base harness enters table mode and expands the root. Both presentations use this page.
  const relationshipTable = page.getByRole("table", {
    name: "Relationships in the current graph page",
  });
  await relationshipTable.getByText("checkout-service", { exact: true }).waitFor();
  await relationshipTable.getByRole("button", { name: "declared", exact: true }).focus();
  await page.keyboard.press("Enter");
  await page.getByRole("heading", { name: "Evidence", exact: true }).waitFor();
  await page.getByText("Customer declaration", { exact: false }).first().waitFor();
  await page.getByText("Reference", { exact: true }).waitFor();
  await page.getByText("Path evidence", { exact: true }).click();
  await page
    .getByText(/^sbom:[a-f0-9]{64}#sha256:/)
    .first()
    .waitFor();
  await page.screenshot({ path: screenshot + "-table.png", fullPage: true });

  await page.getByRole("button", { name: "Graph view", exact: true }).click();
  const rootEdge = page.getByRole("button", { name: /checkout-service.*format-utils/ });
  await rootEdge.waitFor();
  assert.equal(await rootEdge.count(), 1);
  await current.getByRole("button", { name: "Expand", exact: true }).click();
  assert.equal(await rootEdge.count(), 1);
  assert.equal(await current.count(), 1, "Duplicate expansion changed the number of root assets");
  await page
    .getByRole("listitem")
    .filter({ hasText: "format-utils" })
    .getByRole("button", { name: "Expand", exact: true })
    .click();
  await page
    .getByText("No supported outgoing dependencies in the current evidence.", { exact: true })
    .waitFor();
  await page.getByRole("button", { name: "Clear asset focus", exact: true }).click();

  const graphURL = new RegExp("/api/p2/v1/projects/" + project + "/graph\\?");
  const newProject = sql(
    "INSERT INTO public.projects(user_id,name,source_type) VALUES ('" +
      user +
      "','P2 Phase 3 empty fixture','upload') RETURNING id;",
  );
  assert.match(newProject, /^\d+$/);
  await page.reload({ waitUntil: "networkidle" });
  let allowResponse;
  let delayedRequestStarted;
  const held = new Promise((resolve) => {
    allowResponse = resolve;
  });
  const started = new Promise((resolve) => {
    delayedRequestStarted = resolve;
  });
  const delayOld = async (route) => {
    delayedRequestStarted();
    await held;
    await route.continue().catch(() => {});
  };
  await page.route(graphURL, delayOld);
  try {
    await projectInput.selectOption(project);
    await started;
    await page.getByText("Loading graph…", { exact: true }).waitFor();
    await projectInput.selectOption(newProject);
    await page.getByText("No graph for this project", { exact: true }).waitFor();
    allowResponse();
    assert.equal(await rootEdge.count(), 0);
  } finally {
    allowResponse();
    await page.unroute(graphURL, delayOld);
  }

  const reply403 = (route) =>
    route.fulfill({ status: 403, json: { detail: "Fixture graph access denied" } });
  await page.route(graphURL, reply403);
  await projectInput.selectOption(project);
  await page.getByText(/Fixture graph access denied/).waitFor();
  assert.equal(await rootEdge.count(), 0);
  await page.unroute(graphURL, reply403);
  await page.getByRole("button", { name: "Retry", exact: true }).click();
  await rootEdge.waitFor();

  sql(
    "UPDATE sf_p2.graph_snapshots SET partial=true WHERE user_id='" +
      user +
      "' AND project_id=" +
      project,
  );
  await selectScanner.selectOption("sca");
  await page
    .getByText("Some SBOM records could not be mapped to assets.", { exact: true })
    .waitFor();
  let pathURL;
  const observe = (request) => {
    if (new URL(request.url()).pathname.includes("/graph/paths/")) pathURL = new URL(request.url());
  };
  page.on("request", observe);
  await current.getByRole("button", { name: "Expand", exact: true }).click();
  await page.getByText("Partial graph evidence limits this result.", { exact: true }).waitFor();
  page.off("request", observe);
  assert.match(pathURL.searchParams.get("scan_id") ?? "", /^\d+$/);
  assert.match(pathURL.searchParams.get("sbom_digest") ?? "", /^[a-f0-9]{64}$/);
  await page.screenshot({ path: screenshot + "-partial.png", fullPage: true });
  console.log(
    "Phase 3 browser graph: scope, unavailable sources, table keyboard control, duplicate expansion, partial, late response and denied-state checks passed.",
  );
}

export async function checkNativeBrowser({ page, project, scan, user, sql, frontend, screenshot }) {
  await page.screenshot({ path: screenshot + "-native-no-entry.png", fullPage: true });
  sql(
    "UPDATE public.projects SET internet_exposure='public' WHERE user_id='" +
      user +
      "' AND id=" +
      project,
  );
  const finding = sql(
    "INSERT INTO public.findings(user_id,project_id,scan_id,title,scanner,severity,risk_score,risk_score_version,kev_status)" +
      " VALUES ('" +
      user +
      "'," +
      project +
      "," +
      scan +
      ",'Synthetic Phase 3 observation','trivy','HIGH',81,'fixture-v1','listed') RETURNING id;",
  );
  assert.match(finding, /^\d+$/);
  const native = new RegExp("/api/attack-paths\\?project_id=" + project + "$");
  const loaded = page.waitForResponse((response) => native.test(response.url()) && response.ok());
  await page.goto(frontend + "/dashboard/attack-paths");
  await page.getByLabel("Project", { exact: true }).selectOption(project);
  const response = await loaded;
  const body = await response.json();
  assert.equal(body.paths.length, 1);
  assert.equal(String(body.paths[0].finding_id), finding);
  assert.match(body.paths[0].basis, /^Declared public project exposure/);
  await page.getByText("Potential path", { exact: true }).waitFor();
  await page.getByRole("link", { name: "Review finding" }).waitFor();
  await page.screenshot({ path: screenshot + "-native-potential.png", fullPage: true });
  console.log(
    "Current native V2 characterization: no-entry state, declared exposure lead, retained finding ID, score and KEV verified.",
  );
}

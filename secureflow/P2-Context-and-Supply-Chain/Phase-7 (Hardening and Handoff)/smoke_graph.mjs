import { spawnSync } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import { createRequire } from "node:module";
const require = createRequire(process.env.P2_BROWSER_PACKAGE_JSON || import.meta.url);
const { chromium } = require("playwright-core");
const migrated = process.env.P2_UI_STACK === "closure";
const disabled = process.env.P2_UI_STACK === "integration-disabled";
const integrated = disabled || process.env.P2_UI_STACK === "integration";
const defaultApiPort = disabled
  ? "8065"
  : integrated
    ? "8064"
    : migrated
      ? "8014"
      : (process.env.P2_TEST_API_PORT ?? "8000");
const defaultAuth = integrated
  ? "http://127.0.0.1:54621"
  : migrated
    ? "http://127.0.0.1:54421"
    : "http://127.0.0.1:54321";
const defaultFrontend = disabled
  ? "http://127.0.0.1:5195"
  : integrated
    ? "http://127.0.0.1:5194"
    : migrated
      ? "http://127.0.0.1:5184"
      : "http://127.0.0.1:5173";
const service = process.env.P2_UI_SERVICE_ROLE;
const anon = process.env.SUPABASE_ANON_KEY;
function loopback(value) {
  const url = new URL(value);
  if (
    url.protocol !== "http:" ||
    !["127.0.0.1", "localhost"].includes(url.hostname) ||
    url.username ||
    url.password ||
    !url.port ||
    url.pathname !== "/" ||
    url.search ||
    url.hash
  ) {
    throw new Error("The browser smoke requires explicit loopback services");
  }
  return url.origin;
}
const api = loopback(process.env.P2_UI_AUTH_URL ?? defaultAuth);
const frontend = loopback(process.env.P2_UI_FRONTEND_URL ?? defaultFrontend);
const backend = loopback(process.env.P2_UI_BACKEND_URL ?? "http://127.0.0.1:" + defaultApiPort);
const testApiPort = new URL(backend).port;
const database =
  process.env.P2_TEST_DB_CONTAINER ??
  (integrated
    ? "supabase_db_secureflow-v2-p2-integration-20261203"
    : migrated
      ? "supabase_db_secureflow-p2-closure"
      : "supabase_db_secureflow-p2-local");
if (!/^supabase_db_[a-z0-9][a-z0-9-]{2,70}$/.test(database) || !service) {
  throw new Error("The browser smoke requires a named local database and Auth credential");
}
const credentials = {
  apikey: service,
  Authorization: "Bearer " + service,
  "Content-Type": "application/json",
};
const email = "p2-ui-" + randomUUID() + "@secureflow-test.example";
const password = randomBytes(24).toString("base64url");
let step = "creating the local test user";
let user;
let browser;

function sql(statement) {
  const result = spawnSync(
    "docker",
    [
      "exec",
      "-i",
      database,
      "psql",
      "-X",
      "-q",
      "-tA",
      "-v",
      "ON_ERROR_STOP=1",
      "-U",
      "postgres",
      "-d",
      "postgres",
    ],
    { input: statement, encoding: "utf-8", timeout: 10_000 },
  );
  if (result.status !== 0) throw new Error("Local PostgreSQL returned an error");
  return result.stdout.trim();
}
try {
  const created = await fetch(api + "/auth/v1/admin/users", {
    method: "POST",
    headers: credentials,
    body: JSON.stringify({
      email,
      password,
      email_confirm: true,
      user_metadata: { first_name: "Fixture" },
    }),
  });
  if (!created.ok) throw new Error("Local Auth user creation failed");
  ({ id: user } = await created.json());
  if (!/^[a-f0-9-]{36}$/.test(user)) throw new Error("Unexpected local Auth id");

  step = "seeding a project and scan";
  const project = sql(
    "INSERT INTO public.projects(user_id,name,source_type) VALUES ('" +
      user +
      "','P2 fixture workspace','upload') RETURNING id;",
  );
  if (!/^\d+$/.test(project)) throw new Error("Unexpected local project id");
  const scan = sql(
    "INSERT INTO public.scans(user_id,project_id,scan_type,status) VALUES ('" +
      user +
      "'," +
      project +
      ",'sca','completed') RETURNING id;",
  );

  step = "starting the browser and signing in";
  browser = await chromium.launch({
    executablePath:
      process.env.P2_UI_BROWSER_BIN ??
      (process.platform === "win32"
        ? "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"
        : undefined),
    headless: true,
    args: ["--disable-background-networking", "--disable-sync"],
  });
  const page = await browser.newPage({ viewport: { width: 1420, height: 1000 } });
  // This smoke test only uses locally configured services.
  await page.route("**/*", (route) => {
    const url = new URL(route.request().url());
    if (!["127.0.0.1", "localhost"].includes(url.hostname)) return route.abort();
    if (url.port === "8000" && testApiPort !== "8000") {
      url.port = testApiPort;
      return route.continue({ url: url.href });
    }
    return route.continue();
  });
  await page.goto(frontend + "/login", { waitUntil: "networkidle", timeout: 60_000 });
  await page.getByLabel("Work email").fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.waitForURL("**/dashboard", { timeout: 30_000 });

  if (disabled) {
    step = "verifying disabled dependency graph";
    if (!anon) throw new Error("The disabled probe requires the local anonymous Auth key");
    const token = await fetch(api + "/auth/v1/token?grant_type=password", {
      method: "POST",
      headers: { apikey: anon, "Content-Type": "application/json" },
      body: JSON.stringify({ email, password }),
    });
    if (!token.ok) throw new Error("Could not authenticate the disabled API probe");
    const response = await fetch(
      backend + "/api/p2/v1/projects/" + project + "/scans/" + scan + "/sboms",
      { headers: { Authorization: "Bearer " + (await token.json()).access_token } },
    );
    if (response.status !== 404) throw new Error("Disabled endpoint returned " + response.status);
    let p2Requests = 0;
    page.on("request", (request) => {
      if (new URL(request.url()).pathname.startsWith("/api/p2/")) p2Requests++;
    });
    await page.goto(frontend + "/dashboard/context", { waitUntil: "networkidle" });
    await page.getByText("Dependency graph is disabled for this deployment.").waitFor();
    if ((await page.getByRole("link", { name: "Dependency graph", exact: true }).count()) !== 0)
      throw new Error("The disabled graph is still in navigation");
    if (p2Requests !== 0) throw new Error("The disabled graph sent an API request");
    if (process.argv[2]) await page.screenshot({ path: process.argv[2], fullPage: true });
  } else {
    step = "opening the graph page";
    await page.getByRole("link", { name: "Dependency graph" }).click();
    await page.getByRole("heading", { name: "Dependency graph" }).waitFor();
    step = "selecting the project";
    await page.getByLabel("Project").first().selectOption(project);
    step = "selecting the scan";
    await page.getByLabel("Scan for import").selectOption(scan);
    step = "uploading CycloneDX";
    await page.getByLabel("CycloneDX JSON").setInputFiles({
      name: "fixture.cdx.json",
      mimeType: "application/json",
      buffer: Buffer.from(
        JSON.stringify({
          bomFormat: "CycloneDX",
          specVersion: "1.6",
          version: 1,
          components: [
            {
              type: "library",
              name: "checkout-service",
              "bom-ref": "parent",
              purl: "pkg:npm/fixture-checkout@1.0.0",
            },
            {
              type: "library",
              name: "format-utils",
              "bom-ref": "child",
              purl: "pkg:npm/fixture-format@2.0.0",
            },
          ],
          dependencies: [{ ref: "parent", dependsOn: ["child"] }],
        }),
      ),
    });
    step = "waiting for the dependency edge";
    const edge = page.getByRole("button", { name: /checkout-service.*format-utils/ });
    await edge.waitFor({ timeout: 30_000 });
    await page.getByRole("heading", { name: "SBOM provenance" }).waitFor();
    step = "checking the scanner filter";
    await page.getByLabel("Scanner", { exact: true }).selectOption("container");
    await page.getByText("No graph for this project", { exact: true }).waitFor();
    await page.getByLabel("Scanner", { exact: true }).selectOption("sca");
    await edge.waitFor();
    step = "checking that unlinked assets match no finding filters";
    for (const [label, value] of [
      ["Finding severity", "HIGH"],
      ["Recorded reachability", "PRESENT"],
    ]) {
      const filter = page.getByLabel(label, { exact: true });
      await filter.selectOption(value);
      await page.getByText("No assets match these filters.", { exact: true }).waitFor();
      await filter.selectOption("");
      await edge.waitFor();
    }
    step = "checking edge evidence";
    await edge.click();
    await page.getByText("Reference", { exact: true }).waitFor();
    await page
      .getByText("Welcome back", { exact: true })
      .waitFor({ state: "hidden", timeout: 10_000 });
    step = "checking the table fallback and lazy asset expansion";
    await page.getByRole("button", { name: "Table view", exact: true }).click();
    await page.getByRole("cell", { name: "checkout-service", exact: true }).waitFor();
    await page
      .getByRole("listitem")
      .filter({ hasText: "checkout-service" })
      .getByRole("button", { name: "Expand", exact: true })
      .click();
    await page.getByRole("heading", { name: "Connected assets" }).waitFor();
    await page.getByText("Potential Lead", { exact: true }).waitFor();
    await page.screenshot({ path: process.argv[2], fullPage: true });
    if (process.argv[3]) {
      step = "checking the declared-only fixture path";
      // The smoke-test account owns this sole edge. No other account or scan is seeded here.
      sql(
        "UPDATE sf_p2.graph_edges SET evidence_level='DECLARED' WHERE user_id='" +
          user +
          "' AND project_id=" +
          project +
          " AND scan_id=" +
          scan,
      );
      await page.reload({ waitUntil: "networkidle" });
      await page.getByLabel("Project").first().selectOption(project);
      await page
        .getByRole("listitem")
        .filter({ hasText: "checkout-service" })
        .getByRole("button", { name: "Expand", exact: true })
        .click();
      await page.getByText("Potential Lead", { exact: true }).waitFor();
      await page.screenshot({ path: process.argv[3], fullPage: true });
    }
  }
  if (integrated) {
    step = "checking the V2 attack paths page";
    await page.goto(frontend + "/dashboard/attack-paths");
    await page.getByRole("heading", { name: "Attack paths", exact: true }).waitFor();
    await page.getByText("Public entry point not established", { exact: true }).waitFor();
  }
  console.log(
    disabled
      ? "Passed disabled browser smoke test: login, disabled graph without API requests, and native V2 attack paths."
      : "Passed enabled browser smoke test: sign-in, scanner and finding filters, SBOM provenance, evidence, table and lazy expansion.",
  );
} catch (error) {
  console.error("Local browser smoke test failed while " + step + ".");
  if (!step.includes("signing in")) console.error(error.message.split("\n")[0]);
  process.exitCode = 1;
} finally {
  if (browser) await browser.close();
  if (user) {
    sql("DELETE FROM sf_p2.sbom_documents WHERE user_id = '" + user + "';");
    await fetch(api + "/auth/v1/admin/users/" + user, { method: "DELETE", headers: credentials });
  }
}

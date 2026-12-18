import assert from "node:assert/strict";
import { createHash } from "node:crypto";

export async function checkReachabilityBrowser({
  page,
  user,
  project,
  scan,
  sql,
  api,
  backend,
  anon,
  email,
  password,
  screenshot,
}) {
  const finding = sql(
    "INSERT INTO public.findings(user_id,project_id,scan_id,title,scanner,severity,installed_version)" +
      " VALUES ('" +
      user +
      "'," +
      project +
      "," +
      scan +
      ",'p2-phase4-fixture','trivy','HIGH','1.0.0') RETURNING id;",
  );
  assert.match(finding, /^\d+$/);
  const bom = {
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    version: 1,
    components: [
      {
        type: "library",
        name: "Phase 4 browser fixture",
        "bom-ref": "fixture",
        purl: "pkg:npm/p2-phase4-fixture@1.0.0",
        properties: [{ name: "secureflow:finding:id", value: finding }],
      },
    ],
  };
  const data = Buffer.from(JSON.stringify(bom));
  const digest = createHash("sha256").update(data).digest("hex");
  sql(
    "INSERT INTO sf_p2.sbom_documents(user_id,project_id,scan_id,digest,input_digest,origin,engine_version,observed_at,bom)" +
      " VALUES ('" +
      user +
      "'," +
      project +
      "," +
      scan +
      ",'" +
      digest +
      "','" +
      digest +
      "','trivy','0.73.0',clock_timestamp(),convert_from(decode('" +
      data.toString("base64") +
      "','base64'),'UTF8')::jsonb);",
  );
  const login = await fetch(api + "/auth/v1/token?grant_type=password", {
    method: "POST",
    headers: { apikey: anon, "Content-Type": "application/json" },
    body: JSON.stringify({ email, password }),
  });
  assert(login.ok, "Local fixture Auth token request failed");
  const token = (await login.json()).access_token;
  const graph = "/api/p2/v1/projects/" + project + "/graph";
  const rebuild = await fetch(backend + graph + "/rebuild/" + scan + "/" + digest, {
    method: "POST",
    headers: { Authorization: "Bearer " + token },
  });
  assert(rebuild.ok, "Local graph rebuild failed");

  await page.reload({ waitUntil: "networkidle" });
  await page.getByLabel("Project").first().selectOption(project);
  const item = page.getByRole("listitem").filter({ hasText: "Phase 4 browser fixture" });
  await item.getByRole("button", { name: "Expand", exact: true }).click();
  const control = page.getByRole("button", { name: "Finding #" + finding + " reachability" });
  await control.click();
  const panel = page.getByRole("region", { name: "Reachability for finding " + finding });
  await panel.getByText("present", { exact: true }).waitFor();
  await panel.getByText(/Function-level or runtime reachability is unknown/).waitFor();
  await panel.getByText("finding:" + finding, { exact: true }).waitFor();
  await page.getByRole("button", { name: "Table view", exact: true }).click();
  await panel.getByText("present", { exact: true }).waitFor();
  await panel.screenshot({ path: screenshot });
  await page.getByLabel("Recorded reachability", { exact: true }).selectOption("PRESENT");
  await item.waitFor();
  assert.equal(await panel.count(), 0);
  console.log(
    "Phase 4 authenticated graph: registered finding ID, live passive assessment, limitations, matching reachability filter and table parity passed.",
  );
}

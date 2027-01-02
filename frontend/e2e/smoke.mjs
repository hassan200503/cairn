import { spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const stateDir = await mkdtemp(path.join(tmpdir(), "cairn-e2e-"));
const fixture = "tests/fixtures/fastboot/pixel8_getvar_all.json";

let server;
let browser;
let baseUrl;

async function launchBrowser() {
  if (process.env.CAIRN_E2E_BROWSER) {
    return chromium.launch({ channel: process.env.CAIRN_E2E_BROWSER, headless: true });
  }
  const candidates = [
    process.env.CHROME_PATH,
    process.platform === "win32"
      ? "C:/Program Files/Google/Chrome/Application/chrome.exe"
      : undefined,
    "/usr/bin/google-chrome",
    "/usr/bin/google-chrome-stable",
    "/usr/bin/chromium",
    "/usr/bin/chromium-browser",
  ].filter(Boolean);
  for (const executablePath of candidates) {
    if (existsSync(executablePath)) {
      return chromium.launch({ executablePath, headless: true });
    }
  }
  return chromium.launch({ channel: "chrome", headless: true });
}

async function startServer() {
  const logs = [];
  const child = spawn(
    "uv",
    [
      "run",
      "python",
      "-m",
      "cairn.ui.server",
      "--port",
      "0",
      "--no-browser",
      "--state-dir",
      stateDir,
    ],
    {
      cwd: root,
      detached: process.platform !== "win32",
      env: { ...process.env, PYTHONUNBUFFERED: "1" },
      stdio: ["ignore", "pipe", "pipe"],
    },
  );
  child.stderr.on("data", (chunk) => logs.push(chunk.toString()));
  const url = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`server did not start:\n${logs.join("")}`));
    }, 60000);
    let buffer = "";
    child.stdout.on("data", (chunk) => {
      buffer += chunk.toString();
      const match = buffer.match(/http:\/\/127\.0\.0\.1:\d+\//);
      if (match) {
        clearTimeout(timer);
        resolve(match[0]);
      }
    });
    child.on("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.on("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`server exited with ${code}:\n${logs.join("")}`));
    });
  });
  return { child, url };
}

async function stopServer(child) {
  if (!child || child.exitCode !== null) return;
  if (process.platform === "win32") {
    spawnSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" });
    return;
  }
  try {
    process.kill(-child.pid, "SIGTERM");
  } catch {
    child.kill("SIGTERM");
  }
}

try {
  const started = await startServer();
  server = started.child;
  baseUrl = started.url;

  browser = await launchBrowser();
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
  const errors = [];
  page.on("console", (message) => {
    if (message.type() === "error") errors.push(`console: ${message.text()}`);
  });
  page.on("pageerror", (error) => errors.push(`pageerror: ${error.message}`));

  await page.goto(baseUrl, { waitUntil: "networkidle" });
  await page.getByText("Know the path").waitFor();
  const token = await page.locator('meta[name="cairn-token"]').getAttribute("content");
  if (!token) throw new Error("the dashboard did not receive an API token");

  await page.getByRole("button", { name: "Run demo preflight" }).click();
  await page.locator(".demo-card").waitFor({ timeout: 60000 });
  await page.locator(".demo-stage-grid").waitFor({ timeout: 60000 });
  const demoText = await page.locator(".demo-card").innerText();
  if (!demoText.includes("Blocking rules") || !demoText.includes("UNKNOWN")) {
    throw new Error(`demo preflight did not report its fail-closed verdict: ${demoText}`);
  }
  if (!demoText.includes("SIMULATED")) {
    throw new Error(`demo preflight was not labelled SIMULATED: ${demoText}`);
  }

  await page.evaluate(() => {
    window.location.hash = "device";
  });
  await page.getByRole("heading", { name: "Device Probe", exact: true }).waitFor();
  await page.locator('input[placeholder="optional"]').fill("SIM123");
  await page.locator('input[placeholder="transcripts/probe.json"]').fill(fixture);
  await page.getByRole("button", { name: "Probe device" }).click();
  await page.getByText("Probe evidence").waitFor();
  const probeText = await page.locator(".result-area").innerText();
  if (!probeText.includes("SIMULATED") || !probeText.includes("shiba")) {
    throw new Error(`probe result did not show evidence: ${probeText}`);
  }

  await page.getByRole("button", { name: "Jobs", exact: true }).click();
  await page.getByRole("heading", { name: "Jobs", exact: true }).waitFor();
  await page.getByLabel("Request JSON").fill(JSON.stringify({ simulate: fixture }));
  await page.getByRole("button", { name: "Queue job" }).click();
  await page.getByText("Live stream").waitFor();
  await page.getByText("Stream closed").waitFor({ timeout: 30000 });
  const jobsText = await page.locator(".jobs-grid").innerText();
  if (!jobsText.includes("SUCCEEDED")) throw new Error(`job did not succeed: ${jobsText}`);

  const topbarText = await page.locator(".topbar").innerText();
  if (!topbarText.includes("Simulator-only")) {
    throw new Error(`the default policy badge is not simulator-only: ${topbarText}`);
  }

  await page.evaluate(() => {
    window.location.hash = "artifacts";
  });
  await page.getByRole("heading", { name: "Artifacts", exact: true }).waitFor();
  await page.locator("select").first().selectOption("transcript");
  await page.locator('input[type="file"]').setInputFiles(path.join(root, fixture));
  await page.getByRole("button", { name: "Upload artifact" }).click();
  await page.locator(".data-table").waitFor({ timeout: 15000 });
  const artifactText = await page.locator(".data-table").innerText();
  if (!artifactText.includes("pixel8_getvar_all.json")) {
    throw new Error(`artifact upload was not listed: ${artifactText}`);
  }

  await page.evaluate(() => {
    window.location.hash = "approvals";
  });
  await page.getByRole("heading", { name: "Approvals", exact: true }).waitFor();
  await page.getByRole("button", { name: "Generate approval key" }).first().click();
  await page.getByText("Approval keygen").waitFor({ timeout: 15000 });

  await page.getByRole("button", { name: "Devices", exact: true }).click();
  await page.getByRole("heading", { name: "Devices", exact: true }).waitFor();
  await page.getByRole("button", { name: "Detect Samsung device" }).click();
  await page.getByText("Samsung detection").waitFor({ timeout: 15000 });
  const detectText = await page.locator(".result-area").last().innerText();
  if (!detectText.includes("SIMULATED") || !detectText.includes("v2.1.0")) {
    throw new Error(`Samsung simulated detect did not report SIMULATED: ${detectText}`);
  }

  const sidebarText = await page.locator(".side-nav").innerText();
  for (const visible of ["Overview", "AI Flash", "Devices", "Jobs", "AI Providers", "About"]) {
    if (!sidebarText.includes(visible)) {
      throw new Error(`Sidebar is missing ${visible}: ${sidebarText}`);
    }
  }
  for (const removed of [
    "Host Doctor",
    "Device Probe",
    "Preflight Wizard",
    "Artifacts",
    "AVB & Trust",
    "Rollback",
    "Virtual A/B",
    "Catalog",
    "Recovery Kit",
    "Approvals",
    "Samsung Flash",
    "Advisor",
    "Execute (SIM)",
  ]) {
    if (sidebarText.includes(removed)) {
      throw new Error(`Sidebar still shows the removed manual page ${removed}: ${sidebarText}`);
    }
  }
  for (const [route, heading] of [
    ["doctor", "Host Doctor"],
    ["wizard", "Preflight Wizard"],
    ["avb", "AVB & Trust"],
    ["rollback", "Rollback Oracle"],
    ["vab", "Virtual A/B"],
    ["catalog", "Catalog"],
    ["recovery", "Recovery Kit"],
    ["samsung", "Samsung Flash"],
    ["advisor", "Advisor"],
    ["admin", "AI Providers"],
    ["execute", "Execute (SIM)"],
  ]) {
    await page.evaluate((target) => {
      window.location.hash = target;
    }, route);
    await page.getByRole("heading", { name: heading, exact: true }).waitFor();
    if (route === "samsung") {
      await page.getByText("Transfer budget (HF-0003)").waitFor({ timeout: 5000 });
    }
  }

  // AI Flash: simulation-first flow with premium mode banners (synthetic event stream).
  const flowJob = {
    id: "flowtest1",
    kind: "flash_flow",
    device_key: null,
    state: "running",
    created_at: new Date().toISOString(),
    started_at: new Date().toISOString(),
    finished_at: null,
    progress: 60,
    message: "Running simulation flash · attempt 1",
    result: null,
    error: null,
  };
  const flowEvents = [
    ["flash_flow_started", { max_attempts: 3, mode: "simulation", label: "Running simulation flash", verification_level: "V0", simulated: true }],
    ["flash_phase", { phase: "simulate", label: "Running simulation flash", state: "running", attempt: 1, max_attempts: 3, mode: "simulation", verification_level: "SIMULATED" }],
    ["thinking", { step: 1, reasoning: "The flow supplied the simulation inputs. Run execute in simulation mode." }],
    ["flash_learning", { attempt: 1, ok: true, promoted: false, reason: "not enough data", candidate_score: 0.8, baseline_score: 0.5, training_runs: 1, total_samples: 2, parameter_count: 9000, weights_sha256: "abc123def456" }],
    ["software_search", { state: "running", message: "Searching software indexes for the best match", verification_level: "V0" }],
    ["software_download", { state: "running", percent: 42, filename: "AP_A065FXXS7BYJ1.tar.md5", bytes: 4200, total: 10000, speed_bps: 1024, message: "Downloading AP_A065FXXS7BYJ1.tar.md5 · 42%", citation: "fixture software index", verification_level: "V0" }],
    ["flash_phase", { phase: "simulate", label: "Simulation flash succeeded", state: "succeeded", attempt: 1, max_attempts: 3, mode: "simulation", verification_level: "SIMULATED" }],
    ["flash_phase", { phase: "real", label: "Running real flash", state: "running", attempt: 2, max_attempts: 3, mode: "real", verification_level: "V0" }],
  ];
  await page.route("**/api/jobs", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON();
    if (body?.kind === "flash_flow") {
      return route.fulfill({ status: 202, contentType: "application/json", body: JSON.stringify({ job: flowJob }) });
    }
    return route.fallback();
  });
  await page.route("**/api/jobs/flowtest1/events*", (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/event-stream",
      body: flowEvents.map(([kind, data]) => `event: ${kind}\ndata: ${JSON.stringify(data)}\n\n`).join(""),
    }),
  );
  await page.route("**/api/jobs/flowtest1", (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ job: flowJob }) }),
  );
  await page.getByRole("button", { name: "AI Flash", exact: true }).click();
  await page.getByRole("heading", { name: /Plug in a device/ }).waitFor();
  await page.getByPlaceholder("transcripts/probe.json").fill(fixture);
  await page.getByText("DEVICE DETECTED", { exact: true }).waitFor({ timeout: 15000 });
  await page.locator(".flash-glow-button").click();
  await page.locator(".flash-mode-banner.mode-real").waitFor({ timeout: 15000 });
  const flashText = await page.locator(".flash-page").innerText();
  for (const expected of [
    "Running simulation flash",
    "Running real flash",
    "Flow vitals",
    "Downloading software",
    "AP_A065FXXS7BYJ1.tar.md5",
    "42%",
  ])
    if (!flashText.includes(expected)) throw new Error(`AI Flash page is missing ${expected}: ${flashText}`);
  for (const removed of ["Cairn mind", "Neural network", "Package path (optional)"]) {
    if (flashText.includes(removed)) {
      throw new Error(`AI Flash page still shows the removed panel ${removed}: ${flashText}`);
    }
  }
  const thoughts = page.locator(".ai-thoughts");
  await thoughts.waitFor();
  if (await thoughts.evaluate((element) => element.hasAttribute("open"))) {
    throw new Error("AI thoughts stream should be collapsed by default");
  }

  // Samsung Download Mode auto-flow: a ready profile plus one Download Mode
  // device starts the simulation without a click; the confirmation dialog then
  // sends the typed approval with the single-use simulation grant.
  await page.getByRole("button", { name: "Overview", exact: true }).click();
  await page.unroute("**/api/jobs");
  await page.unroute("**/api/jobs/flowtest1/events*");
  await page.unroute("**/api/jobs/flowtest1");
  const consentSentence = "I ACCEPT THE FULL WIPE OF DEVICE A065F WITH CSC A065FOJM7BYJ1";
  const confirmPhrase = "I ACCEPT A REAL DEVICE WRITE";
  const simResult = {
    simulated_succeeded: true,
    mode: "simulation",
    simulation_id: "sim-grant-1234567890",
    simulation_expires_at: new Date(Date.now() + 900000).toISOString(),
    verification_level: "V0",
    final: "Simulated Samsung factory reset completed.",
  };
  const realResult = {
    simulated_succeeded: true,
    real_attempted: true,
    real_succeeded: true,
    mode: "real",
    verification_level: "V0",
    final: "Real phase completed through the gated transport (V0).",
  };
  const makeJob = (id, request) => ({
    id,
    kind: "flash_flow",
    device_key: null,
    state: "running",
    created_at: new Date().toISOString(),
    started_at: new Date().toISOString(),
    finished_at: null,
    progress: 20,
    message: "queued",
    result: null,
    error: null,
    request,
  });
  const simJob = makeJob("simjob1", { use_profile: true });
  const realJob = makeJob("realjob1", { use_profile: true, real: true });
  let autoSimRequest = null;
  let autoRealRequest = null;
  await page.route("**/api/policy", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        real_execution: {
          enabled: true,
          default: "disabled",
          env_var: "CAIRN_ENABLE_REAL_EXECUTION",
          confirmation_phrase: confirmPhrase,
          gate: "ADR-032",
          support_note: "test policy",
        },
      }),
    }),
  );
  await page.route("**/api/flash_auto", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        configured: true,
        profile: {
          enabled: true,
          platform: "samsung",
          operation: "wipe",
          heimdall: "C:/tools/heimdall.exe",
          plan: "C:/tools/plan.json",
          pit: "C:/tools/pit.txt",
          device_model: "A065F",
          device_binary_floor: 7,
          token: "C:/tools/token.json",
          key: "C:/tools/key.hex",
        },
        policy: { enabled: true, confirmation_phrase: confirmPhrase },
        preflight: {
          simulation_ready: true,
          real_ready: true,
          operation: "wipe",
          plan_model: "A065F",
          csc_version: "A065FOJM7BYJ1",
          plan_wipe: true,
          approval_state: "TRUE",
          consent_sentence: consentSentence,
          confirmation_phrase: confirmPhrase,
          checks: [{ name: "approval", ok: true, detail: "approval binding matches" }],
          blocking: [],
        },
      }),
    }),
  );
  await page.route("**/api/devices", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({
        simulated: false,
        ok: true,
        detail: "",
        raw_serials_returned: false,
        devices: [
          {
            id: "samsung:download-mode",
            serial_sha256: null,
            state: "download",
            transport: "samsung-download",
            platform: "samsung",
          },
        ],
        samsung: {
          configured: true,
          available: true,
          detected: true,
          version: "v2.1.0",
          detail: "Samsung Download Mode detected (Heimdall v2.1.0)",
        },
      }),
    }),
  );
  await page.route("**/api/jobs", (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON();
    if (body?.kind === "flash_flow") {
      if (body.request?.real === true) {
        autoRealRequest = body.request;
        return route.fulfill({ status: 202, contentType: "application/json", body: JSON.stringify({ job: realJob }) });
      }
      autoSimRequest = body.request;
      return route.fulfill({ status: 202, contentType: "application/json", body: JSON.stringify({ job: simJob }) });
    }
    return route.fallback();
  });
  await page.route("**/api/jobs/simjob1/events*", (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/event-stream",
      body: [
        ["flash_flow_started", { max_attempts: 2, mode: "simulation", label: "Running simulation flash", verification_level: "V0", simulated: true }],
        ["flash_phase", { phase: "simulate", label: "Simulation flash succeeded", state: "succeeded", attempt: 1, max_attempts: 2, mode: "simulation", verification_level: "V0" }],
        ["finished", { state: "succeeded" }],
      ]
        .map(([kind, data]) => `event: ${kind}\ndata: ${JSON.stringify(data)}\n\n`)
        .join(""),
    }),
  );
  await page.route("**/api/jobs/simjob1", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ job: { ...simJob, state: "succeeded", progress: 100, result: simResult } }),
    }),
  );
  await page.route("**/api/jobs/realjob1/events*", (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/event-stream",
      body: [
        ["flash_flow_started", { max_attempts: 1, mode: "real", label: "Running real flash", verification_level: "V0", simulated: false }],
        ["flash_progress", { mode: "real", phase: "real", percent: 40, message: "Samsung USB driver ready", attempt: 1, verification_level: "V0" }],
        ["flash_phase", { phase: "real", label: "Real flash completed", state: "succeeded", attempt: 1, max_attempts: 1, mode: "real", verification_level: "V0" }],
        ["flash_real_result", { ok: true, verification_level: "V0" }],
        ["finished", { state: "succeeded" }],
      ]
        .map(([kind, data]) => `event: ${kind}\ndata: ${JSON.stringify(data)}\n\n`)
        .join(""),
    }),
  );
  await page.route("**/api/jobs/realjob1", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      body: JSON.stringify({ job: { ...realJob, state: "succeeded", progress: 100, result: realResult } }),
    }),
  );
  await page.getByRole("button", { name: "AI Flash", exact: true }).click();
  await page.getByRole("heading", { name: /Plug in a device/ }).waitFor();
  await page.getByRole("dialog").waitFor({ timeout: 15000 });
  const portalParent = await page
    .locator(".flash-modal-backdrop")
    .evaluate((element) => element.parentElement?.tagName ?? "");
  if (portalParent !== "BODY") {
    throw new Error(`Confirmation dialog is not portaled to body: ${portalParent}`);
  }
  await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
  const dialogBox = await page.getByRole("dialog").boundingBox();
  const viewport = page.viewportSize();
  if (
    !dialogBox ||
    !viewport ||
    dialogBox.y < 0 ||
    dialogBox.y + dialogBox.height > viewport.height
  ) {
    throw new Error(`Confirmation dialog is outside the viewport after scroll: ${JSON.stringify(dialogBox)}`);
  }
  if (!autoSimRequest || autoSimRequest.use_profile !== true || autoSimRequest.real === true) {
    throw new Error(`Samsung auto-flow did not auto-start the simulation: ${JSON.stringify(autoSimRequest)}`);
  }
  const stageBefore = await page.locator(".flash-stage-board").innerText();
  for (const expected of ["Detected", "100%", "Simulation flash", "Real flash"]) {
    if (!stageBefore.includes(expected)) {
      throw new Error(`Stage progress board is missing ${expected}: ${stageBefore}`);
    }
  }
  const orbBefore = await page.locator(".detect-orb").innerText();
  for (const expected of [
    "DEVICE DETECTED",
    "Detected",
    "Simulation flash",
    "Real flash",
    "100%",
    "0%",
  ]) {
    if (!orbBefore.includes(expected)) {
      throw new Error(`Detect orb progress is missing ${expected}: ${orbBefore}`);
    }
  }
  const approve = page.getByRole("button", { name: "Approve real flash" });
  if (await approve.isDisabled()) {
    throw new Error("Approve was disabled despite a ready preflight and real-enabled policy");
  }
  const editableInputs = await page.getByRole("dialog").locator("input:not([readonly])").count();
  if (editableInputs !== 0) {
    throw new Error(`The approval dialog still requires typing: ${editableInputs} editable inputs`);
  }
  const recordedStatements = await page
    .getByRole("dialog")
    .locator("input[readonly]")
    .evaluateAll((elements) => elements.map((element) => element.value));
  if (!recordedStatements.includes(confirmPhrase) || !recordedStatements.includes(consentSentence)) {
    throw new Error(`Approval dialog does not show the exact statements: ${JSON.stringify(recordedStatements)}`);
  }
  await approve.click();
  await page.getByText("Real flash completed", { exact: true }).waitFor({ timeout: 15000 });
  const realStageAfter = await page
    .locator(".flash-stage-card")
    .filter({ hasText: "Real flash" })
    .innerText();
  if (!realStageAfter.includes("100%")) {
    throw new Error(`Real flash stage progress did not reach 100%: ${realStageAfter}`);
  }
  const orbAfter = await page.locator(".detect-orb").innerText();
  if (!orbAfter.includes("100%")) {
    throw new Error(`Detect orb did not show real flash completion: ${orbAfter}`);
  }
  if (
    !autoRealRequest ||
    autoRealRequest.real !== true ||
    autoRealRequest.use_profile !== true ||
    autoRealRequest.simulation_id !== "sim-grant-1234567890" ||
    autoRealRequest.confirmation !== confirmPhrase ||
    autoRealRequest.consent !== consentSentence
  ) {
    throw new Error(`Approve did not send the bound real request: ${JSON.stringify(autoRealRequest)}`);
  }

  await page.getByRole("button", { name: "About", exact: true }).click();
  await page.getByRole("heading", { name: "About Cairn", exact: true }).waitFor();
  await page.getByPlaceholder("SR-004").fill("SR-004");
  await page.getByRole("button", { name: "Explain check" }).click();
  await page.getByText("Rollback Oracle").waitFor({ timeout: 5000 });

  if (errors.length) throw new Error(errors.join("\n"));
  console.log("UI e2e passed: demo preflight, probe, jobs SSE, uploads, approvals, devices, and all pages rendered.");
} finally {
  if (browser) await browser.close();
  await stopServer(server);
  await rm(stateDir, { recursive: true, force: true });
}

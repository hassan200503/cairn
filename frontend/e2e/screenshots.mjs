import { spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync } from "node:fs";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

// Capture the desktop workbench pages into docs/screenshots for the README.
// Cairn is a PC/laptop workbench; there are no mobile captures.
// Run from the repo root after `npm --prefix frontend run build`:
//   node frontend/e2e/screenshots.mjs

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const outDir = path.join(root, "docs", "screenshots");
const stateDir = await mkdtemp(path.join(tmpdir(), "cairn-shots-"));
const fixture = path.join(root, "tests/fixtures/fastboot/pixel8_getvar_all.json");
const sha = (text) => createHash("sha256").update(text).digest("hex");

async function launchBrowser() {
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

let server;
let browser;
let baseUrl;

async function postJson(token, endpoint, body = {}) {
  const response = await fetch(`${baseUrl}api/${endpoint}`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Cairn-Token": token },
    body: JSON.stringify(body),
  });
  const payload = await response.json();
  if (!response.ok) throw new Error(`${endpoint} failed (${response.status}): ${JSON.stringify(payload)}`);
  return payload;
}

async function uploadPath(token, kind, name, filePath) {
  const bytes = await readFile(filePath);
  const response = await fetch(
    `${baseUrl}api/artifacts?kind=${encodeURIComponent(kind)}&name=${encodeURIComponent(name)}`,
    {
      method: "POST",
      headers: { "Content-Type": "application/octet-stream", "X-Cairn-Token": token },
      body: new Uint8Array(bytes),
    },
  );
  const payload = await response.json();
  if (!response.ok) throw new Error(`upload ${name} failed (${response.status}): ${JSON.stringify(payload)}`);
  return payload.artifact;
}

async function chooseArtifact(page, labelText, optionText) {
  const select = page.locator("label", { hasText: labelText }).locator("select").first();
  await select.waitFor({ timeout: 10000 });
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    const texts = await select.locator("option").allTextContents();
    if (texts.length > 1) {
      const index = texts.findIndex((text) => text.includes(optionText));
      if (index > 0) {
        await select.selectOption({ index });
        return;
      }
    }
    await page.waitForTimeout(200);
  }
  throw new Error(`artifact option ${optionText} did not appear for ${labelText}`);
}

async function mockFlow(target, jobId, events, message) {
  const job = {
    id: jobId,
    kind: "flash_flow",
    device_key: null,
    state: "running",
    created_at: new Date().toISOString(),
    started_at: new Date().toISOString(),
    finished_at: null,
    progress: 55,
    message,
    result: null,
    error: null,
  };
  await target.route("**/api/jobs", async (route) => {
    if (route.request().method() !== "POST") return route.fallback();
    const body = route.request().postDataJSON();
    if (body?.kind === "flash_flow") {
      return route.fulfill({ status: 202, contentType: "application/json", body: JSON.stringify({ job }) });
    }
    return route.fallback();
  });
  await target.route(`**/api/jobs/${jobId}/events*`, (route) =>
    route.fulfill({
      status: 200,
      contentType: "text/event-stream",
      body: events.map(([kind, data]) => `event: ${kind}\ndata: ${JSON.stringify(data)}\n\n`).join(""),
    }),
  );
  await target.route(`**/api/jobs/${jobId}`, (route) =>
    route.fulfill({ status: 200, contentType: "application/json", body: JSON.stringify({ job }) }),
  );
}

try {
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
  server = child;
  const url = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error("server did not start")), 60000);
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
  });
  baseUrl = url;

  browser = await launchBrowser();
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });

  await page.goto(url, { waitUntil: "networkidle" });
  await page.getByText("Know the path").waitFor();
  await page.screenshot({ path: path.join(outDir, "ui-overview.png") });
  const token = await page.locator('meta[name="cairn-token"]').getAttribute("content");
  if (!token) throw new Error("the dashboard did not receive an API token");

  // AI Flash: detection state.
  await page.getByRole("button", { name: "AI Flash", exact: true }).click();
  await page.getByRole("heading", { name: /Plug in a device/ }).waitFor();
  await page.getByPlaceholder("transcripts/probe.json").fill(fixture);
  await page.getByText("DEVICE DETECTED", { exact: true }).waitFor({ timeout: 15000 });
  await page.screenshot({ path: path.join(outDir, "ui-flash.png") });

  // AI Flash: running simulation flash (synthetic event stream, clearly a UI capture).
  await mockFlow(
    page,
    "shots-sim",
    [
      ["flash_flow_started", { max_attempts: 3, mode: "simulation", label: "Running simulation flash", verification_level: "V0", simulated: true }],
      ["flash_phase", { phase: "simulate", label: "Running simulation flash", state: "running", attempt: 1, max_attempts: 3, mode: "simulation", verification_level: "SIMULATED" }],
      ["thinking", { step: 1, reasoning: "The flow supplied the simulation inputs. Run execute in simulation mode." }],
      ["flash_learning", { attempt: 1, ok: true, promoted: false, reason: "not enough data", candidate_score: 0.8, baseline_score: 0.5, training_runs: 1, total_samples: 2, parameter_count: 9000, weights_sha256: "abc123def456" }],
    ],
    "Running simulation flash · attempt 1",
  );
  await page.locator(".flash-glow-button").click();
  await page.locator(".flash-mode-banner.mode-sim").waitFor({ timeout: 15000 });
  await page.locator(".flash-mode-banner").scrollIntoViewIfNeeded();
  await page.waitForTimeout(700);
  await page.screenshot({ path: path.join(outDir, "ui-flash-simulation.png") });

  // AI Flash: running real flash after a simulated success.
  const page2 = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
  await page2.goto(url, { waitUntil: "networkidle" });
  await page2.getByRole("button", { name: "AI Flash", exact: true }).click();
  await page2.getByRole("heading", { name: /Plug in a device/ }).waitFor();
  await page2.getByPlaceholder("transcripts/probe.json").fill(fixture);
  await page2.getByText("DEVICE DETECTED", { exact: true }).waitFor({ timeout: 15000 });
  await mockFlow(
    page2,
    "shots-real",
    [
      ["flash_flow_started", { max_attempts: 3, mode: "simulation", label: "Running simulation flash", verification_level: "V0", simulated: true }],
      ["flash_phase", { phase: "simulate", label: "Running simulation flash", state: "running", attempt: 1, max_attempts: 3, mode: "simulation", verification_level: "SIMULATED" }],
      ["flash_retry", { attempt: 1, max_attempts: 3, reason: "execute returned status 409: session is not READY", next_attempt: 2 }],
      ["thinking", { step: 2, reasoning: "The session was not ready. Retry with the supplied session and finish the simulation." }],
      ["flash_learning", { attempt: 2, ok: true, promoted: false, reason: "not enough data", candidate_score: 0.9, baseline_score: 0.5, training_runs: 2, total_samples: 4, parameter_count: 10880, weights_sha256: "f9e8d7c6b5a4" }],
      ["flash_phase", { phase: "simulate", label: "Simulation flash succeeded", state: "succeeded", attempt: 2, max_attempts: 3, mode: "simulation", verification_level: "SIMULATED" }],
      ["flash_phase", { phase: "real", label: "Running real flash", state: "running", attempt: 2, max_attempts: 3, mode: "real", verification_level: "V0" }],
    ],
    "Running simulation flash · attempt 2",
  );
  await page2.locator(".flash-glow-button").click();
  await page2.locator(".flash-mode-banner.mode-real").waitFor({ timeout: 15000 });
  await page2.locator(".flash-mode-banner").scrollIntoViewIfNeeded();
  await page2.waitForTimeout(700);
  await page2.screenshot({ path: path.join(outDir, "ui-flash-real.png") });
  await page2.close();

  // Seed artifacts for the wizard/execute screenshots using the synthetic demo workspace.
  const demo = await postJson(token, "demo");
  await uploadPath(token, "package", "factory.zip", demo.package);
  await uploadPath(token, "index", "index.json", demo.index);

  await page.getByRole("button", { name: "Artifacts", exact: true }).click();
  await page.getByRole("heading", { name: "Artifacts", exact: true }).waitFor();
  await page.locator("select").first().selectOption("transcript");
  await page.locator('input[type="file"]').setInputFiles(fixture);
  await page.getByRole("button", { name: "Upload artifact" }).click();
  await page.locator(".data-table").waitFor({ timeout: 15000 });
  await page.screenshot({ path: path.join(outDir, "ui-artifacts.png") });

  // Device Probe: read-only getvar replay.
  await page.getByRole("button", { name: "Device Probe", exact: true }).click();
  await page.getByRole("heading", { name: "Device Probe", exact: true }).waitFor();
  await page.getByPlaceholder("optional").fill("SIM123");
  await page.getByPlaceholder("transcripts/probe.json").fill(fixture);
  await page.getByRole("button", { name: "Probe device" }).click();
  await page.getByText("Probe evidence").waitFor();
  await page.screenshot({ path: path.join(outDir, "ui-probe.png") });

  // Jobs: queue a simulated probe and stream SSE.
  await page.getByRole("button", { name: "Jobs", exact: true }).click();
  await page.getByRole("heading", { name: "Jobs", exact: true }).waitFor();
  await page.locator("label", { hasText: "kind" }).locator("select").selectOption("probe");
  await page.getByLabel("Request JSON").fill(JSON.stringify({ simulate: fixture }));
  await page.getByRole("button", { name: "Queue job" }).click();
  await page.getByText("Stream closed").waitFor({ timeout: 30000 });
  await page.screenshot({ path: path.join(outDir, "ui-jobs.png") });

  // Preflight Wizard: run the synthetic demo package/index/transcript.
  await page.getByRole("button", { name: "Preflight Wizard", exact: true }).click();
  await page.getByRole("heading", { name: "Preflight Wizard", exact: true }).waitFor();
  await chooseArtifact(page, "package artifact", "factory.zip");
  await chooseArtifact(page, "hash index artifact", "index.json");
  await chooseArtifact(page, "simulate transcript artifact", "pixel8_getvar_all.json");
  await page.getByRole("button", { name: "Run preflight" }).click();
  await page.getByText("Preflight stages").waitFor({ timeout: 30000 });
  await page.getByText("Preflight stages").evaluate((el) => el.scrollIntoView({ block: "start" }));
  await page.waitForTimeout(300);
  await page.screenshot({ path: path.join(outDir, "ui-wizard.png") });

  // Recovery Kit: run the SIMULATED M6 drill with a transcript for the staged restore path.
  const assetPath = path.join(stateDir, "shots-persist.img");
  const passPath = path.join(stateDir, "shots-passphrase.txt");
  const vaultPath = path.join(stateDir, "shots-vault.json");
  const stagedPath = path.join(stateDir, "drill-staging", "drill-persist.img");
  const drillTranscript = path.join(stateDir, "shots-drill.json");
  const assetBytes = Buffer.from("persist-partition-content-0123456789");
  await writeFile(assetPath, assetBytes);
  await writeFile(passPath, "drill-passphrase-1234");
  await writeFile(
    drillTranscript,
    JSON.stringify({
      schema_version: 1,
      device: { name: "Synthetic drill fixture" },
      steps: [
        {
          argv: ["flash", "persist", stagedPath],
          exit_code: 0,
          stdout: "OKAY",
          stderr: "",
        },
      ],
    }),
  );
  await page.getByRole("button", { name: "Recovery Kit", exact: true }).click();
  await page.getByRole("heading", { name: "Recovery Kit", exact: true }).waitFor();
  await page.getByRole("tab", { name: "M6 recovery drill" }).click();
  await page.getByLabel(/^partition/).fill("persist");
  await page.getByLabel(/^asset image/).fill(assetPath);
  await page.getByLabel(/^expected asset sha256/).fill(createHash("sha256").update(assetBytes).digest("hex"));
  await page.getByLabel(/^vault/).fill(vaultPath);
  await page.getByLabel(/^passphrase file/).fill(passPath);
  await page.getByLabel(/^simulate transcript/).fill(drillTranscript);
  await page.getByLabel(/^product/).fill("shiba");
  await page.getByLabel(/^serial sha256/).fill(sha("serial-a"));
  await page.getByLabel(/^device fingerprint/).fill(sha("fp-a"));
  await page.getByLabel(/^other serial sha256/).fill(sha("serial-b"));
  await page.getByLabel(/^other fingerprint/).fill(sha("fp-b"));
  await page.getByLabel(/^last-resort recovery path/).fill("EDL 9008 entry via test point, service only");
  await page.getByRole("button", { name: "Run drill (SIMULATED)" }).click();
  await page.getByText("M6 drill result").waitFor({ timeout: 30000 });
  await page.getByText("M6 drill result").evaluate((el) => el.scrollIntoView({ block: "start" }));
  await page.waitForTimeout(300);
  await page.screenshot({ path: path.join(outDir, "ui-recovery.png") });

  // Execute (SIM): gated approved-plan inputs with the simulator default.
  await page.getByRole("button", { name: "Execute (SIM) SIM", exact: true }).click();
  await page.getByRole("heading", { name: "Execute (SIM)", exact: true }).waitFor();
  await chooseArtifact(page, "wizard session artifact", "session-");
  await chooseArtifact(page, "simulate transcript artifact", "pixel8_getvar_all.json");
  await page.screenshot({ path: path.join(outDir, "ui-execute.png") });

  await page.getByRole("button", { name: "Samsung Flash", exact: true }).click();
  await page.getByRole("heading", { name: "Samsung Flash", exact: true }).waitFor();
  await page.getByText("Transfer budget (HF-0003)").scrollIntoViewIfNeeded();
  await page.screenshot({ path: path.join(outDir, "ui-samsung.png") });

  await page.getByRole("button", { name: "Devices", exact: true }).click();
  await page.getByRole("heading", { name: "Devices", exact: true }).waitFor();
  await page.getByRole("button", { name: "Detect Samsung device" }).click();
  await page.getByText("Samsung detection").waitFor({ timeout: 15000 });
  await page.screenshot({ path: path.join(outDir, "ui-devices.png") });

  await page.getByRole("button", { name: "Advisor", exact: true }).click();
  await page.getByRole("heading", { name: "Advisor", exact: true }).waitFor();
  await page.getByText("Advisor boundary").waitFor();
  await page.screenshot({ path: path.join(outDir, "ui-advisor.png") });

  await page.getByRole("button", { name: "About", exact: true }).click();
  await page.getByRole("heading", { name: "About Cairn", exact: true }).waitFor();
  await page.getByText("AI flash flow").evaluate((el) => el.scrollIntoView({ block: "start" }));
  await page.waitForTimeout(400);
  await page.screenshot({ path: path.join(outDir, "ui-about.png") });

  console.log(
    "screenshots written: ui-overview, ui-flash, ui-flash-simulation, ui-flash-real, ui-artifacts, ui-probe, ui-jobs, ui-wizard, ui-recovery, ui-execute, ui-samsung, ui-devices, ui-advisor, ui-about",
  );
} finally {
  if (browser) await browser.close();
  if (server && server.exitCode === null) {
    if (process.platform === "win32") {
      spawnSync("taskkill", ["/pid", String(server.pid), "/T", "/F"], { stdio: "ignore" });
    } else {
      try {
        process.kill(-server.pid, "SIGTERM");
      } catch {
        server.kill("SIGTERM");
      }
    }
  }
  await rm(stateDir, { recursive: true, force: true });
}

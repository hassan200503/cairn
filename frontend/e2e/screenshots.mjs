import { spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

// Capture the v0.3.2 workbench pages into docs/screenshots for the README.
// Run from the repo root after `npm --prefix frontend run build`:
//   node frontend/e2e/screenshots.mjs

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const outDir = path.join(root, "docs", "screenshots");
const stateDir = await mkdtemp(path.join(tmpdir(), "cairn-shots-"));
const fixture = path.join(root, "tests/fixtures/fastboot/pixel8_getvar_all.json");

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

  browser = await launchBrowser();
  const page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });

  await page.goto(url, { waitUntil: "networkidle" });
  await page.getByText("Know the path").waitFor();
  await page.screenshot({ path: path.join(outDir, "ui-overview.png") });

  const mockFlow = async (target, jobId, events) => {
    const job = {
      id: jobId,
      kind: "flash_flow",
      device_key: null,
      state: "running",
      created_at: new Date().toISOString(),
      started_at: new Date().toISOString(),
      finished_at: null,
      progress: 55,
      message: "Running simulation flash · attempt 1",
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
  };

  await page.getByRole("button", { name: "AI Flash", exact: true }).click();
  await page.getByRole("heading", { name: /Plug in a device/ }).waitFor();
  await page.getByPlaceholder("transcripts/probe.json").fill(fixture);
  await page.getByText("DEVICE DETECTED", { exact: true }).waitFor({ timeout: 15000 });
  await page.screenshot({ path: path.join(outDir, "ui-flash.png") });

  await mockFlow(page, "shots-sim", [
    ["flash_flow_started", { max_attempts: 3, mode: "simulation", label: "Running simulation flash", verification_level: "V0", simulated: true }],
    ["flash_phase", { phase: "simulate", label: "Running simulation flash", state: "running", attempt: 1, max_attempts: 3, mode: "simulation", verification_level: "SIMULATED" }],
    ["thinking", { step: 1, reasoning: "The flow supplied the simulation inputs. Run execute in simulation mode." }],
    ["flash_learning", { attempt: 1, ok: true, promoted: false, reason: "not enough data", candidate_score: 0.8, baseline_score: 0.5, training_runs: 1, total_samples: 2, parameter_count: 9000, weights_sha256: "abc123def456" }],
  ]);
  await page.locator(".flash-glow-button").click();
  await page.locator(".flash-mode-banner.mode-sim").waitFor({ timeout: 15000 });
  await page.locator(".flash-mode-banner").scrollIntoViewIfNeeded();
  await page.waitForTimeout(700);
  await page.screenshot({ path: path.join(outDir, "ui-flash-simulation.png") });

  const page2 = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
  await page2.goto(url, { waitUntil: "networkidle" });
  await page2.getByRole("button", { name: "AI Flash", exact: true }).click();
  await page2.getByRole("heading", { name: /Plug in a device/ }).waitFor();
  await page2.getByPlaceholder("transcripts/probe.json").fill(fixture);
  await page2.getByText("DEVICE DETECTED", { exact: true }).waitFor({ timeout: 15000 });
  await mockFlow(page2, "shots-real", [
    ["flash_flow_started", { max_attempts: 3, mode: "simulation", label: "Running simulation flash", verification_level: "V0", simulated: true }],
    ["flash_phase", { phase: "simulate", label: "Running simulation flash", state: "running", attempt: 1, max_attempts: 3, mode: "simulation", verification_level: "SIMULATED" }],
    ["flash_retry", { attempt: 1, max_attempts: 3, reason: "execute returned status 409: session is not READY", next_attempt: 2 }],
    ["thinking", { step: 2, reasoning: "The session was not ready. Retry with the supplied session and finish the simulation." }],
    ["flash_learning", { attempt: 2, ok: true, promoted: false, reason: "not enough data", candidate_score: 0.9, baseline_score: 0.5, training_runs: 2, total_samples: 4, parameter_count: 10880, weights_sha256: "f9e8d7c6b5a4" }],
    ["flash_phase", { phase: "simulate", label: "Simulation flash succeeded", state: "succeeded", attempt: 2, max_attempts: 3, mode: "simulation", verification_level: "SIMULATED" }],
    ["flash_phase", { phase: "real", label: "Running real flash", state: "running", attempt: 2, max_attempts: 3, mode: "real", verification_level: "V0" }],
  ]);
  await page2.locator(".flash-glow-button").click();
  await page2.locator(".flash-mode-banner.mode-real").waitFor({ timeout: 15000 });
  await page2.locator(".flash-mode-banner").scrollIntoViewIfNeeded();
  await page2.waitForTimeout(700);
  await page2.screenshot({ path: path.join(outDir, "ui-flash-real.png") });
  await page2.close();

  await page.getByRole("button", { name: "Artifacts", exact: true }).click();
  await page.getByRole("heading", { name: "Artifacts", exact: true }).waitFor();
  await page.locator("select").first().selectOption("transcript");
  await page.locator('input[type="file"]').setInputFiles(fixture);
  await page.getByRole("button", { name: "Upload artifact" }).click();
  await page.locator(".data-table").waitFor({ timeout: 15000 });
  await page.screenshot({ path: path.join(outDir, "ui-artifacts.png") });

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
  await page.getByPlaceholder("SR-004").fill("SR-004");
  await page.getByRole("button", { name: "Explain check" }).click();
  await page.getByText("Rollback Oracle").waitFor({ timeout: 5000 });
  await page.getByText("Check explainer").scrollIntoViewIfNeeded();
  await page.screenshot({ path: path.join(outDir, "ui-about.png") });

  console.log(
    "screenshots written: ui-overview, ui-flash, ui-flash-simulation, ui-flash-real, ui-artifacts, ui-samsung, ui-devices, ui-advisor, ui-about",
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

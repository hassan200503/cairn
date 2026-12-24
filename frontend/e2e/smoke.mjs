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
  await page.locator(".demo-card").waitFor();
  await page.locator(".demo-stage-grid").waitFor();
  const demoText = await page.locator(".demo-card").innerText();
  if (!demoText.includes("Blocking rules") || !demoText.includes("UNKNOWN")) {
    throw new Error(`demo preflight did not report its fail-closed verdict: ${demoText}`);
  }
  if (!demoText.includes("SIMULATED")) {
    throw new Error(`demo preflight was not labelled SIMULATED: ${demoText}`);
  }

  await page.getByRole("button", { name: "Device Probe", exact: true }).click();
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

  await page.getByRole("button", { name: "Artifacts", exact: true }).click();
  await page.getByRole("heading", { name: "Artifacts", exact: true }).waitFor();
  await page.locator("select").first().selectOption("transcript");
  await page.locator('input[type="file"]').setInputFiles(path.join(root, fixture));
  await page.getByRole("button", { name: "Upload artifact" }).click();
  await page.locator(".data-table").waitFor({ timeout: 15000 });
  const artifactText = await page.locator(".data-table").innerText();
  if (!artifactText.includes("pixel8_getvar_all.json")) {
    throw new Error(`artifact upload was not listed: ${artifactText}`);
  }

  await page.getByRole("button", { name: "Approvals", exact: true }).click();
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

  for (const [nav, heading] of [
    ["Host Doctor", "Host Doctor"],
    ["Preflight Wizard", "Preflight Wizard"],
    ["AVB & Trust", "AVB & Trust"],
    ["Rollback", "Rollback Oracle"],
    ["Virtual A/B", "Virtual A/B"],
    ["Catalog", "Catalog"],
    ["Recovery Kit", "Recovery Kit"],
    ["Samsung Flash", "Samsung Flash"],
    ["Advisor", "Advisor"],
    ["About", "About Cairn"],
    ["Execute (SIM) SIM", "Execute (SIM)"],
  ]) {
    await page.getByRole("button", { name: nav, exact: true }).click();
    await page.getByRole("heading", { name: heading, exact: true }).waitFor();
    if (nav === "Samsung Flash") {
      await page.getByText("Transfer budget (HF-0003)").waitFor({ timeout: 5000 });
    }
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

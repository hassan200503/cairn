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

  await page.getByRole("button", { name: "AI Flash", exact: true }).click();
  await page.getByRole("heading", { name: /Plug in a device/ }).waitFor();
  await page.getByPlaceholder("transcripts/probe.json").fill(fixture);
  await page.getByText("DEVICE DETECTED", { exact: true }).waitFor({ timeout: 15000 });
  await page.screenshot({ path: path.join(outDir, "ui-flash.png") });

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
    "screenshots written: ui-overview, ui-flash, ui-artifacts, ui-samsung, ui-devices, ui-advisor, ui-about",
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

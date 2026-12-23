// Drives the real demo in a browser, checks the flow and saves the README images.
// Usage: node scripts/screenshots.js   (needs Playwright; ffmpeg for the GIF)
const { spawn, execFileSync } = require("node:child_process");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const assert = require("node:assert");
const { chromium } = require("playwright");

const root = path.resolve(__dirname, "..");
const images = path.join(root, "docs", "images");

(async () => {
  const demo = spawn("python3", ["-u", "-m", "codeguardian", "demo", "--no-browser"], { cwd: root }); // NOSONAR: developer script using the developer's own tools
  const frames = fs.mkdtempSync(path.join(os.tmpdir(), "cg-frames-"));
  let browser;
  try {
    let output = "";
    const url = await new Promise((resolve, reject) => {
      demo.on("exit", () => reject(new Error("demo stopped: " + output)));
      demo.stdout.on("data", (chunk) => {
        output += chunk;
        const found = /http:\/\/127\.0\.0\.1:\d+\//.exec(output);
        if (found) resolve(found[0]);
      });
    });
    const project = /throwaway copy\): (.+)/.exec(output)[1].trim();

    browser = await chromium.launch();
    const page = await browser.newPage({ viewport: { width: 1280, height: 760 }, deviceScaleFactor: 2 });
    const errors = [];
    page.on("pageerror", (error) => errors.push(error.message));
    page.on("console", (message) => message.type() === "error" && errors.push(message.text()));
    let frame = 0;
    const shot = () => page.screenshot({ path: path.join(frames, `${frame++}.png`) });
    const ready = () => page.getByRole("button", { name: "Accept fix" }).waitFor();
    const open = async (title) => {
      await page.locator(".row", { hasText: title }).click();
      await ready();
    };

    await page.goto(url);
    await ready();
    await open("SQL query built from strings");
    await page.screenshot({ path: path.join(images, "review.png") });
    await shot();

    const users = path.join(project, "users.py");
    assert(fs.readFileSync(users, "utf8").includes("'{email}'"), "nothing applied before Accept");
    await page.getByRole("button", { name: "Accept fix" }).click();
    await page.getByText("1 of 10 reviewed").waitFor();
    assert(fs.readFileSync(users, "utf8").includes("(email,)"), "Accept writes the shown fix");
    await ready();
    await shot();

    await page.getByRole("button", { name: "Reject", exact: true }).click();
    await page.getByText("2 of 10 reviewed").waitFor();
    await ready();
    await shot();

    await page.locator(".row", { hasText: "SQL query" }).click();
    await page.getByRole("button", { name: "Undo" }).waitFor();
    await shot();
    await page.getByRole("button", { name: "Undo" }).click();
    await ready();
    assert(fs.readFileSync(users, "utf8").includes("'{email}'"), "Undo restores the file");

    // Accept everything that is left, one click each.
    while (await page.locator(".row.open").count()) {
      await page.locator(".row.open").first().click();
      await ready();
      await page.getByRole("button", { name: "Accept fix" }).click();
      await page.waitForTimeout(150);
    }
    await page.getByRole("heading", { name: "All reviewed" }).waitFor();
    await page.locator("#list").evaluate((list) => { list.scrollTop = 0; });
    await page.screenshot({ path: path.join(images, "done.png") });
    await shot();
    execFileSync("python3", ["-c", // NOSONAR: developer script using the developer's own tools
      "import ast,pathlib,sys; [ast.parse(p.read_bytes()) for p in pathlib.Path(sys.argv[1]).rglob('*.py')]",
      project]);
    execFileSync("python3", ["-m", "unittest", "discover", "-s", "tests"], // NOSONAR: developer script using the developer's own tools
      { cwd: project, env: { ...process.env, PYTHONDONTWRITEBYTECODE: "1" } });
    assert.deepStrictEqual(errors, [], "no browser errors");

    const hasFfmpeg = (() => { try { execFileSync("ffmpeg", ["-version"]); return true; } // NOSONAR: developer script using the developer's own tools
      catch { return false; } })();
    if (hasFfmpeg) execFileSync("ffmpeg", ["-y", "-loglevel", "error", "-framerate", "0.5", "-i", // NOSONAR: developer script using the developer's own tools
      path.join(frames, "%d.png"), "-vf",
      "scale=1100:-1:flags=lanczos,split[a][b];[a]palettegen[p];[b][p]paletteuse=dither=none",
      "-loop", "0", path.join(images, "demo.gif")]);
    console.log("demo flow OK; images written to docs/images");
  } finally {
    if (browser) await browser.close();
    demo.kill("SIGINT");
    fs.rmSync(frames, { recursive: true, force: true });
  }
})().catch((error) => { console.error(error); process.exitCode = 1; });

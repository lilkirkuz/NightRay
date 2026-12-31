const { _electron: electron } = require("playwright-core"),
  fs = require("node:fs"),
  path = require("node:path"),
  os = require("node:os"),
  assert = require("node:assert/strict");
async function run() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nightray-ui-"));
  const app = await electron.launch({
    args: ["--user-data-dir=" + dir, "tests/fixture.js", "--release-fixture"],
  });
  try {
    const page = await app.firstWindow();
    page.setDefaultTimeout(9000);
    const clicks = () => app.evaluate(() => globalThis.releaseCalls);
    await page.getByText("Доступна версия 0.9.0").first().click();
    assert.deepEqual(await clicks(), ["check"]);
    await page.locator("[data-a=releaseCheck]").click();
    await page.locator("[data-a=releaseDownload]").waitFor();
    assert.deepEqual(await clicks(), ["check", "check"]);
    await page.screenshot({ path: "build/update08.png" });
    await page.locator("[data-a=releaseDownload]").click();
    await page.getByText(/SHA-256 совпадает/).waitFor();
    assert.deepEqual(await clicks(), ["check", "check", "download", "show"]);
    assert.ok(!fs.existsSync(path.join(dir, "profiles.bin")));
    console.log(
      "Startup check, banner, manual retry, verified installer and reveal OK",
    );
  } finally {
    await app.close();
  }
}
run().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});

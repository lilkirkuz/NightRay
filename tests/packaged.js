// Run on the actual target with an extracted release and a fresh userData directory.
const { _electron: electron } = require("playwright-core");
const fs = require("node:fs"),
  os = require("node:os"),
  path = require("node:path"),
  assert = require("node:assert/strict");
async function run() {
  const target = process.platform + "-" + process.arch;
  assert.ok(["darwin-arm64", "darwin-x64", "win32-x64"].includes(target));
  if (process.platform === "darwin")
    assert.equal(
      require("node:child_process")
        .execFileSync("sysctl", ["-in", "sysctl.proc_translated"], {
          encoding: "utf8",
        })
        .trim() === "1",
      false,
      "Use a native Node runtime",
    );
  const root = path.resolve(
    process.argv[2] ||
      "dist/" + require("../package.json").version + "/NightRay-" + target,
  );
  const bin = path.join(
    root,
    process.platform === "win32"
      ? "NightRay.exe"
      : "NightRay.app/Contents/MacOS/NightRay",
  );
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), "nr-packaged-"));
  const app = await electron.launch({
    executablePath: bin,
    args: ["--user-data-dir=" + temp],
    timeout: 20000,
  });
  try {
    const page = await app.firstWindow();
    page.setDefaultTimeout(8000);
    const errors = [];
    page.on("pageerror", () => errors.push("renderer"));
    const click = (a) =>
      page
        .locator('[data-a="' + a + '"]')
        .first()
        .click();
    await page.locator("nav").waitFor();
    const actual = await app.evaluate(({ app }) => [
      app.isPackaged,
      process.arch,
      app.getVersion(),
      app.getPath("userData"),
    ]);
    assert.deepEqual(actual.slice(0, 3), [
      true,
      process.arch,
      require("../package.json").version,
    ]);
    assert.equal(fs.realpathSync(actual[3]), fs.realpathSync(temp));
    assert.equal(await page.locator("nav button").count(), 4);
    assert.equal(await page.locator('[data-s="connect"]').isChecked(), false);
    await click("p4");
    assert.equal(await page.locator('[data-s="hwid"]').isChecked(), false);
    assert.equal(await page.locator("#interval").inputValue(), "0");
    assert.equal(fs.existsSync(path.join(temp, "device.bin")), false);
    await click("p1");
    assert.equal(await page.locator(".service").count(), 12);
    assert.equal(
      await page.getByRole("checkbox", { name: "YouTube" }).isChecked(),
      true,
    );
    assert.equal(
      await page.getByRole("checkbox", { name: "Яндекс Музыка" }).isChecked(),
      false,
    );
    await click("p10");
    await click("scenario");
    await page.locator("#scenarioText").waitFor();
    await click("close");
    await click("p2");
    await click("sync");
    await page.locator("#pass2").waitFor();
    await click("close");
    await click("p3");
    assert.equal(await page.locator('[data-s="tun"]').isChecked(), false);
    for (const key of ["system", "onOpen", "reconnectLocal"])
      assert.equal(
        await page.locator('[data-s="' + key + '"]').isChecked(),
        false,
      );
    await click("p9");
    assert.equal(
      await page.locator("article .row").first().textContent(),
      "NightRay" + actual[2],
    );
    if (process.env.NR_VERIFY_RELEASE === "1") {
      await page
        .locator("#releaseState")
        .filter({ hasText: "Установлена последняя версия" })
        .waitFor({ timeout: 13500 });
      await page.screenshot({ path: "build/installed08.png" });
      console.log("Public GitHub startup check OK");
    }
    assert.deepEqual(errors, []);
    assert.equal(fs.existsSync(path.join(temp, "profiles.bin")), false);
    console.log(target, actual[2], "packaged launch + pages + defaults OK");
  } finally {
    await app.close();
  }
}
run().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});

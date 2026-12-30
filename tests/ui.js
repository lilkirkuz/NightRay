const { _electron: electron } = require("playwright-core"),
  fs = require("node:fs"),
  assert = require("node:assert/strict"),
  os = require("node:os"),
  path = require("node:path");
const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nightray-ui-"));
async function check() {
  for (const pass of [1, 2]) {
    const app = await electron.launch({
      args: ["--user-data-dir=" + dir, "tests/fixture.js"],
    });
    try {
      const page = await app.firstWindow();
      page.setDefaultTimeout(5000);
      page.on("pageerror", (e) => console.error(e.message));
      const click = (a) =>
        page
          .locator('[data-a="' + a + '"]')
          .first()
          .click();
      await page.locator("nav").waitFor();
      await click("p1");
      const toggle = page.getByRole("checkbox", { name: "YouTube" });
      if (pass === 2) {
        assert.equal(await toggle.isChecked(), false);
        await click("p0");
        await page.getByText("Test server").waitFor();
        continue;
      }
      assert.equal(await toggle.isChecked(), true);
      await page.screenshot({ path: "build/services.png" });
      await toggle.click();
      await click("p0");
      await click("p4");
      await click("p8");
      await click("type:23");
      await page.locator("#input").fill("http://127.0.0.1:18000#Test%20server");
      await click("save");
      await page.getByText("Test server").waitFor();
      await page.waitForSelector("output:empty", { state: "attached" });
      await page.screenshot({ path: "build/home.png" });
      await click("p3");
      await page
        .locator("#port")
        .fill(String(await require("../engine").free()));
      await click("port");
      await page.waitForSelector("body:not(.busy) #port");
      await click("p0");
      await page.locator('[data-s="connect"]').click();
      await page.getByText(/Локальный прокси ·/).waitFor();
      await click("p3");
      const retry = page.locator('[data-s="reconnectLocal"]');
      assert.equal(await retry.isChecked(), false);
      await retry.click();
      await page.waitForSelector(
        'body:not(.busy) [data-s="reconnectLocal"]:checked',
      );
      await click("p0");
      const pid = await app.evaluate(() => {
        const c = globalThis.fixtureCore.child;
        c.kill();
        return c.pid;
      });
      await page
        .getByText(/Локальный прокси перезапущен/)
        .waitFor({ timeout: 15000 });
      assert.notEqual(
        await app.evaluate(() => globalThis.fixtureCore.child.pid),
        pid,
      );
      await click("reconnect");
      await page.waitForSelector('body:not(.busy) [data-s="connect"]:checked');
      await click("p3");
      await retry.click();
      await page.waitForSelector(
        'body:not(.busy) [data-s="reconnectLocal"]:not(:checked)',
      );
      await click("p0");
      await click("p2");
      await page.getByText("Получено").waitFor();
      await click("p0");
      await page.locator('[data-s="connect"]').click();
      await page.getByText("Не подключено").waitFor();
      await click("p3");
      await page.screenshot({ path: "build/tun-settings.png" });
      page.once("dialog", (d) => d.accept());
      await page.locator('[data-s="tun"]').click();
      await page.waitForSelector('body:not(.busy) [data-s="tun"]:checked');
      await click("p0");
      await page.getByText(/Системный туннель · TUN/).waitFor();
      await page.locator('[data-s="connect"]').click();
      await page.getByText("Не подключено").waitFor();
      await click("p3");
      assert.equal(await page.locator('[data-s="tun"]').isChecked(), false);
      await click("p2");
      const archive = async (action) => {
        if (action === "restore") page.once("dialog", (d) => d.accept());
        await click(action);
        if (action === "backup")
          assert.equal(
            await page.locator('[data-s="backupLinks"]').isChecked(),
            false,
          );
        await page.locator("#pass1").fill("synthetic test phrase");
        if (action !== "restore")
          await page.locator("#pass2").fill("synthetic test phrase");
        await click("portable:" + action);
        await page.waitForSelector("body:not(.busy) [data-a=backup]");
      };
      await archive("sync");
      assert.ok(fs.existsSync(path.join(dir, "NightRay-settings-000001.nrs")));
      await click("p1");
      await click("p10");
      await click("scenario");
      await page.screenshot({ path: "build/scenario.png" });
      await click("scenarioRun");
      await page.waitForSelector("body:not(.busy) .service");
      assert.equal(await toggle.isChecked(), true);
      await click("p2");
      page.once("dialog", (d) => d.accept());
      await click("rollback");
      await page.waitForSelector("body:not(.busy) [data-a=backup]");
      await click("p1");
      assert.equal(await toggle.isChecked(), false);
      await click("p2");
      await archive("backup");
      assert.ok(fs.existsSync(path.join(dir, "test.nray")));
      await click("p1");
      await click("p10");
      await click("moduleAdd");
      const mod = page.locator('[data-s^="moduleSwitch:"]');
      await mod.waitFor();
      await page.locator('[data-a^="moduleView:"]').click();
      assert.match(
        await page.locator("dialog textarea").inputValue(),
        /example.org,REJECT/,
      );
      await click("close");
      await mod.click();
      await page.waitForSelector(
        'body:not(.busy) [data-s^="moduleSwitch:"]:not(:checked)',
      );
      await click("p2");
      await archive("restore");
      await click("p1");
      await click("p10");
      assert.equal(await mod.count(), 0);
      await click("p2");
      page.once("dialog", (d) => d.accept());
      await click("rollback");
      await page.waitForSelector("body:not(.busy) [data-a=backup]");
      await click("p1");
      await click("p10");
      await mod.waitFor();
      assert.equal(await mod.isChecked(), false);
      await click("p3");
      const snapshot = path.join(dir, "previous.bin"),
        live = path.join(dir, "profiles.bin");
      const before = fs.readFileSync(live);
      fs.writeFileSync(snapshot, "{}");
      await click("p2");
      page.once("dialog", (d) => d.accept());
      await click("rollback");
      await page.getByText(/Не удалось проверить сохранённую версию/).waitFor();
      assert.deepEqual(fs.readFileSync(live), before);
      await click("p3");
      await page.setViewportSize({ width: 500, height: 670 });
      await page.screenshot({ path: "build/settings.png" });
    } finally {
      await app.close();
    }
  }
  console.log("UI + restart OK");
}
check().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});

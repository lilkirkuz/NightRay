const { _electron: electron } = require("playwright-core");
const fs = require("node:fs"),
  path = require("node:path"),
  os = require("node:os"),
  assert = require("node:assert/strict");
async function run() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nightray-ui-"));
  for (const pass of [1, 2]) {
    const app = await electron.launch({
      args: ["--user-data-dir=" + dir, "tests/fixture.js"],
    });
    try {
      const page = await app.firstWindow();
      page.setDefaultTimeout(7500);
      const errors = [];
      page.on("pageerror", () => errors.push("renderer"));
      const flags = () => app.evaluate(() => globalThis.subscriptionFlags);
      const click = (a) =>
        page
          .locator('[data-a="' + a + '"]')
          .first()
          .click();
      const prefix = (a) =>
        page
          .locator('[data-a^="' + a + ':"]')
          .first()
          .click();
      const hwid = page.locator('[data-s="hwid"]');
      const idle = () => page.waitForSelector("body:not(.busy) nav");
      await idle();
      if (pass === 1) {
        await click("p4");
        assert.equal(await hwid.isChecked(), false);
        await page.locator("#url").fill("https://example.invalid/fixture");
        await page.locator("#name").fill("Demo");
        await hwid.click();
        assert.equal(await page.locator("#agent").isDisabled(), true);
        await page.locator("#interval").selectOption("4");
        await page.locator("#exclude").fill("East");
        await page.waitForTimeout(300);
        await page.screenshot({ path: "build/subscribe06.png" });
        await click("save");
        await idle();
        assert.deepEqual(await flags(), []);
        assert.ok(!fs.existsSync(path.join(dir, "device.bin")));
        await app.evaluate(() => {
          globalThis.allowSubscription = true;
        });
        await click("save");
        await page.getByText("West", { exact: false }).first().waitFor();
        assert.equal(await page.getByText("East", { exact: false }).count(), 0);
        assert.deepEqual(await flags(), [true]);
        await click("p4");
        assert.equal(await hwid.isChecked(), false);
        await page.locator("#url").fill("https://example.invalid/second");
        await page.locator("#name").fill("Second");
        await click("save");
        await page.getByText("Second", { exact: false }).first().waitFor();
        assert.deepEqual(await flags(), [true, false]);
        await prefix("subInfo");
        await prefix("groupMove");
        await idle();
        assert.ok(
          (
            await page.locator('[data-a^="fold:"]').first().textContent()
          ).includes("Second"),
        );
        await prefix("subInfo");
        await prefix("groupMove");
        await idle();
        await click("p3");
        await prefix("subInfo");
        assert.equal(await hwid.isChecked(), true);
        await page.setViewportSize({ width: 500, height: 670 });
        await page.screenshot({ path: "build/subscription-settings06.png" });
        await page.locator("#limit").fill("0");
        await prefix("subOptions");
        await idle();
        await click("p0");
        await page.getByText(/Скрыто/).waitFor();
      } else {
        assert.deepEqual(await flags(), []);
        await prefix("refresh");
        await idle();
        assert.deepEqual(await flags(), [true]);
        await prefix("subInfo");
        assert.equal(await hwid.isChecked(), true);
        assert.equal(await page.locator("#interval").inputValue(), "4");
        await hwid.click();
        await page.locator("#interval").selectOption("0");
        await page.locator("#limit").fill("");
        await prefix("subOptions");
        await idle();
        await prefix("refresh");
        await idle();
        assert.deepEqual(await flags(), [true, false]);
        assert.equal(await page.getByText(/Скрыто/).count(), 0);
      }
      assert.deepEqual(errors, []);
    } finally {
      await app.close();
    }
  }
  console.log(
    "UI consent, rejection, separate groups, order, filters, hidden state, restart and revocation OK",
  );
}
run().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});

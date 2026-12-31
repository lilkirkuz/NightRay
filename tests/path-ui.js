const { _electron: electron } = require("playwright-core");
const assert = require("node:assert/strict"),
  fs = require("node:fs"),
  os = require("node:os"),
  path = require("node:path"),
  http = require("node:http"),
  net = require("node:net");
async function run() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nightray-ui-"));
  const requests = [],
    hops = [];
  const origin = http.createServer((req, res) => {
    assert.equal(req.method, "HEAD");
    requests.push(req.url);
    if (req.url === "/slow") return;
    if (req.url === "/redirect")
      res.writeHead(302, {
        Location: "http://127.0.0.1:" + origin.address().port + "/forbidden",
      });
    else res.writeHead(204);
    res.end();
  });
  const proxies = [0, 1].map((i) =>
    http.createServer().on("connect", (req, socket, head) => {
      hops.push(i);
      socket.on("error", () => {});
      if (i === 0 || req.url !== "127.0.0.1:" + origin.address().port)
        return socket.end("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
      const remote = net.connect(origin.address().port, "127.0.0.1", () => {
        socket.write("HTTP/1.1 200 OK\r\n\r\n");
        remote.write(head);
        remote.pipe(socket).pipe(remote);
      });
      remote.on("error", () => socket.destroy());
      socket.on("close", () => remote.destroy());
    }),
  );
  const servers = [origin, ...proxies];
  for (const server of servers)
    await new Promise((r) => server.listen(0, "127.0.0.1", r));
  let app;
  try {
    app = await electron.launch({
      args: ["--user-data-dir=" + dir, "tests/fixture.js"],
    });
    const page = await app.firstWindow();
    page.setDefaultTimeout(9000);
    const click = (a) =>
      page
        .locator('[data-a="' + a + '"]')
        .first()
        .click();
    const prefix = (a) => page.locator('[data-a^="' + a + ':"]');
    await click("p4");
    await click("p8");
    await click("type:23");
    await page
      .locator("#input")
      .fill(
        proxies
          .map((p, i) => "http://127.0.0.1:" + p.address().port + "#Demo-" + i)
          .join("\n") + "\nhttp://example.invalid:80?downloadSettings=private",
      );
    await click("save");
    await page
      .getByText(/downloadSettings/)
      .first()
      .waitFor();
    await prefix("info").nth(1).click();
    await click("pathSelected");
    const check = async (s, pattern) => {
      await page
        .locator("#probeUrl")
        .fill("http://127.0.0.1:" + origin.address().port + s);
      await prefix("pathRun").click();
      await page.locator("#probeResult").filter({ hasText: pattern }).waitFor();
    };
    assert.deepEqual(hops, []);
    await check("/ok", /Доступен · HTTP 204 · \d+ мс/);
    assert.deepEqual(hops, [1]);
    await page.waitForTimeout(300);
    await page.screenshot({ path: "build/path07.png" });
    await page.locator("#probeCode").selectOption("200");
    await check("/code", /Неожиданный ответ · HTTP 204/);
    await check("/redirect", /302.*переход запрещён/);
    await page.locator("#probeTime").fill("1");
    await check("/slow", /Истекло/);
    await click("close");
    await click("p0");
    await click("pathCurrent");
    assert.equal(await page.locator("#probeUrl").inputValue(), "");
    await check("/blocked", /Нет ответа|Истекло/);
    assert.equal(hops.at(-1), 0);
    assert.deepEqual(requests, ["/ok", "/code", "/redirect", "/slow"]);
    assert.ok(
      !fs
        .readFileSync(path.join(dir, "profiles.bin"), "utf8")
        .includes("/blocked"),
    );
    await click("close");
    await click("p4");
    await click("p8");
    await click("type:23");
    await page.locator("#input").fill(
      "vless://00000000-0000-4000-8000-000000000001@example.org:443?security=tls&type=xhttp&extra=" +
        encodeURIComponent(
          JSON.stringify({
            headers: { "X-Test": "demo" },
            xmux: { maxConnections: 2 },
            downloadSettings: {
              network: "xhttp",
              address: "down.example.org",
              port: 443,
              security: "tls",
              xhttpSettings: { path: "/" },
            },
          }),
        ),
    );
    await click("save");
    await prefix("info").last().click();
    page.once("dialog", (d) => d.accept());
    await click("edit");
    const field = page.locator("#editNode");
    const value = await field.inputValue();
    assert.match(value, /maxConnections: 2/);
    await field.fill(value.replace("maxConnections: 2", "maxConnections: 3"));
    await click("applyEdit");
    await field.waitFor({ state: "detached" });
    await click("p2");
    page.once("dialog", (d) => d.accept());
    await click("export");
    await page.waitForSelector("body:not(.busy) nav");
    const node = require("../profiles")
      .parse(fs.readFileSync(path.join(dir, "test.nray"), "utf8"))
      .nodes.at(-1);
    assert.equal(node["xhttp-opts"].xmux.maxConnections, 3);
    assert.equal(
      node["xhttp-opts"].downloadSettings.address,
      "down.example.org",
    );
    assert.equal(node["xhttp-opts"].headers["X-Test"], "demo");
    console.log("XHTTP import, edit and export verified");
    console.log(
      "UI: selected node, explicit HEAD, status, redirect, timeout, proxy rejection, no direct fallback",
    );
  } finally {
    await app?.close();
    for (const s of servers) {
      s.closeAllConnections();
      s.close();
    }
  }
}
run().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});

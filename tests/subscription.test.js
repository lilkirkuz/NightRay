const test = require("node:test"),
  assert = require("node:assert/strict");
const fs = require("node:fs"),
  path = require("node:path"),
  os = require("node:os"),
  https = require("node:https");
const { execFileSync } = require("node:child_process");
const { vault, options, due } = require("../subscription");
const { update, refreshGroups } = require("../profiles");
const { forExport } = require("../portable");
const body = "http://127.0.0.1:18080#West\nhttp://127.0.0.1:18081#East";
const folder = () => fs.mkdtempSync(path.join(os.tmpdir(), "nr-hwid-test-"));
// Only mock the OS key store in a fresh test directory.
const codec = {
  isEncryptionAvailable: () => true,
  encryptString: (s) => Buffer.from(s),
  decryptString: (b) => b.toString(),
};
test("synthetic HTTPS subscription scoped to an installation, revocation and redirects", async (t) => {
  const dir = folder(),
    key = path.join(dir, "fixture.key"),
    cert = path.join(dir, "fixture.pem");
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "ec",
      "-pkeyopt",
      "ec_paramgen_curve:P-256",
      "-nodes",
      "-days",
      "1",
      "-subj",
      "/CN=localhost",
      "-addext",
      "subjectAltName=IP:127.0.0.1",
      "-keyout",
      key,
      "-out",
      cert,
    ],
    { stdio: "ignore" },
  );
  const ca = fs.readFileSync(cert);
  const requests = [];
  const server = https.createServer(
    { key: fs.readFileSync(key), cert: ca },
    (req, res) => {
      requests.push(req.headers);
      if (req.url === "/redirect") {
        res.writeHead(302, { Location: "https://other.invalid/private" });
        res.end();
        return;
      }
      if (req.url === "/local") {
        res.writeHead(302, { Location: "/items" });
        res.end();
        return;
      }
      res.end(body);
    },
  );
  fs.unlinkSync(key);
  fs.unlinkSync(cert);
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => server.close());
  const origin = "https://127.0.0.1:" + server.address().port;
  let attempts = 0;
  const local = (url, o) =>
    new Promise((resolve, reject) => {
      attempts++;
      if (new URL(url).origin !== origin || o.redirect !== "manual")
        return reject(Error("outside fixture"));
      https
        .get(
          url,
          { headers: o.headers, signal: o.signal, ca, agent: false },
          (res) => {
            const chunks = [];
            res.on("data", (b) => chunks.push(b));
            res.on("end", () =>
              resolve(
                new Response(Buffer.concat(chunks), {
                  headers: res.headers,
                  status: res.statusCode,
                }),
              ),
            );
          },
        )
        .on("error", reject);
    });
  const source = { url: origin + "/items", name: "Group" };
  await update(source, local, vault(dir, codec));
  assert.ok(
    !requests[0]["x-hwid"] && !fs.existsSync(path.join(dir, "device.bin")),
  );
  const first = await update(
    { ...source, hwid: true, url: origin + "/local", agent: "ignored" },
    local,
    vault(dir, codec),
  );
  const id = requests[1]["x-hwid"];
  assert.ok(/^[A-Za-z0-9=-]{10,64}$/.test(id) && id === requests[2]["x-hwid"]);
  assert.ok(requests[1]["user-agent"].startsWith("NightRay/"));
  assert.ok(
    !requests[1]["x-device-model"] &&
      !requests[1]["x-device-os"] &&
      !requests[1]["x-ver-os"],
  );
  await update({ ...first, url: source.url }, local, vault(dir, codec));
  assert.ok(requests.at(-1)["x-hwid"] === id);
  assert.ok(vault(dir, codec)("https://other.invalid") !== id);
  const exported = forExport(
    { groups: [first], group: first.id, enabled: {} },
    true,
  );
  assert.ok(!JSON.stringify(exported).includes(id) && !exported.groups[0].hwid);
  await update(
    { ...first, url: source.url, hwid: false },
    local,
    vault(dir, codec),
  );
  assert.ok(!requests.at(-1)["x-hwid"]);
  const before = attempts;
  await assert.rejects(
    update({ ...first, url: origin + "/redirect" }, local, vault(dir, codec)),
    { code: "redirect" },
  );
  assert.equal(attempts, before + 1);
  fs.writeFileSync(path.join(dir, "device.bin"), "broken");
  await assert.rejects(update(first, local, vault(dir, codec)), {
    code: "device",
  });
  assert.equal(attempts, before + 1);
});
test("device refusal headers preserve nodes and block scheduled retries", async () => {
  const source = { url: "https://example.invalid/items" };
  const g = await update(source, async () => new Response(body));
  g.interval = 1;
  g.hwid = true;
  const s = { groups: [g], group: g.id, index: 0 };
  for (const [header, code] of [
    ["x-hwid-not-supported", "required"],
    ["x-hwid-limit", "limit"],
    ["x-hwid-max-devices-reached", "limit"],
  ]) {
    const result = await refreshGroups(
      s,
      null,
      false,
      async () =>
        new Response(body, { status: 200, headers: { [header]: "true" } }),
      () => "synthetic-only",
    );
    assert.equal(result.failed, 1);
    assert.equal(g.reason, code);
    assert.equal(g.nodes.length, 2);
    assert.equal(due(g, Date.now() + 86400000), false);
  }
});
test("per-group timer, auto open consent, filters and zero visibility", async () => {
  const g = {
    id: "a",
    url: "https://example.invalid/items",
    ...options({ limit: "0", exclude: "east", hwid: true, interval: "2" }),
    updated: Date.now() - 7200100,
  };
  assert.equal(g.hidden, true);
  assert.equal(due(g), true);
  assert.equal(due({ ...g, interval: 0 }), false);
  assert.throws(() => options({ interval: 25 }));
  const s = { groups: [g] },
    request = async () => new Response(body);
  assert.equal(
    (await refreshGroups(s, null, false, request, undefined, "open")).done,
    0,
  );
  const r = await refreshGroups(
    s,
    null,
    false,
    request,
    () => "synthetic-only",
    "scheduled",
  );
  assert.equal(r.done, 1);
  assert.equal(g.nodes.length, 1);
  assert.equal(g.nodes[0].name, "West");
  assert.equal(due(g), false);
});
test("active limit feedback, no reflected ID in imported node names or error", async () => {
  const source = { url: "https://example.invalid/items", hwid: true };
  const id = "synthetic-only";
  const group = await update(
    source,
    async () => new Response(body, { headers: { "x-hwid-active": "true" } }),
    () => id,
  );
  assert.equal(group.deviceLimit, true);
  const reflected = Buffer.from("http://127.0.0.1:8080#" + id).toString(
    "base64",
  );
  await assert.rejects(
    update(
      source,
      async () => new Response(reflected),
      () => id,
    ),
    (err) => !err.message.includes(id),
  );
});

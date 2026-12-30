const { test } = require("node:test"),
  assert = require("node:assert/strict"),
  net = require("node:net");
const { Tunnel } = require("../tunnel"),
  { parse } = require("../profiles");
const { options } = require("../transports");
const { execFileSync } = require("node:child_process");
test("native parser checks fixed TUN policy without applying it", () => {
  assert.match(
    execFileSync("build/nr-tunnel", ["--check"], { encoding: "utf8" }),
    /Policy OK/,
  );
});
test("tunnel readiness and confirmed teardown via simulated peer", async () => {
  const log = [];
  const t = new Tunnel("fixture", (_, [callback, proxy, token]) => {
    assert.equal(proxy, "17890");
    const client = net.connect(+callback, "127.0.0.1", () =>
      client.write(token + "\n"),
    );
    client.on("data", (b) => {
      log.push(b.toString());
      if (b.toString() === "start 192.0.2.1\n") client.write("ready\n");
      if (b.toString() === "stop\n") client.end("stopped\n");
    });
  });
  await t.start(17890, "192.0.2.1");
  assert.equal(t.active, true);
  await assert.rejects(t.start(17890, "192.0.2.1"));
  await t.stop();
  assert.equal(t.active, false);
  assert.equal(log.at(-1), "stop\n");
});
test("permission refusal, invalid input and failed startup leave no tunnel", async () => {
  let tries = 0;
  const t = new Tunnel("fixture", (_, args, fail) => {
    tries++;
    fail();
  });
  await assert.rejects(t.start(80, "192.0.2.1"));
  await assert.rejects(t.start(17890, "invalid"));
  await assert.rejects(t.start(17890, "192.0.2.1"));
  assert.equal(tries, 1);
  assert.equal(t.active, false);
});
test("transport profiles and untrusted scripts", () => {
  const text =
    "brook://wssserver?wssserver=" +
    encodeURIComponent("wss://example.org:443/web") +
    "&password=demo\nlua://do-not-run\njuicity://00000000-0000-4000-8000-000000000001:demo@example.org:443?sni=example.org";
  const result = parse(Buffer.from(text).toString("base64"));
  assert.equal(result.skipped, 1);
  assert.equal(result.nodes.length, 2);
  assert.match(options(result.nodes[0], 18080).link, /^brook:\/\/wssserver/);
  assert.equal(options(result.nodes[1], 18081).sni, "example.org");
  assert.throws(() => parse("lua://ignored"));
  assert.throws(() =>
    parse(
      "brook://server?server=example.org%3A443&password=demo&insecure=true",
    ),
  );
  assert.throws(() =>
    parse(text.split("\n").at(-1) + "&pinned_certchain_sha256=invalid"),
  );
});
test("IP rules and quota headers", async () => {
  const { parseRules } = require("../rules"),
    { lookup } = require("../engine");
  const imported = parseRules(
    "[Rule]\nIP-CIDR,192.0.2.0/24,PROXY,no-resolve\nIP-CIDR6,2001:db8::/32,REJECT\nIP-CIDR,0.0.0.0/33,DIRECT",
  );
  assert.equal(imported.skipped, 1);
  const state = { mode: "rules", enabled: {}, imported: imported.list };
  assert.equal(lookup(state, "192.0.2.1"), "NightRay");
  assert.equal(lookup(state, "192.0.3.1"), "DIRECT");
  assert.equal(lookup(state, "2001:db8::1"), "REJECT");
  const g = await require("../profiles").update(
    { url: "https://example.invalid/sub" },
    async () =>
      new Response("http://example.org:8888", {
        headers: {
          "subscription-userinfo":
            "upload=100; download=200; total=300; expire=1800000000; unknown=123",
        },
      }),
  );
  assert.deepEqual(g.quota, {
    upload: 100,
    download: 200,
    total: 300,
    expire: 1800000000,
  });
});

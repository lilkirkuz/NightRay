const test = require("node:test"),
  assert = require("node:assert/strict");
const { parse, update, refreshGroups } = require("../profiles");
const { moduleFrom, parseRules, ordered, serialize } = require("../rules");
const { lookup } = require("../engine");
const { seal, open } = require("../portable");
const { execFileSync } = require("node:child_process");
const { options } = require("../transports");
const uuid = "00000000-0000-4000-8000-000000000001";
test("XHTTP configs accepted by Xray, no arbitrary provider graph", () => {
  for (const type of ["vless", "vmess", "trojan"])
    for (const mode of ["auto", "packet-up", "stream-up", "stream-one"]) {
      const p = parse(
        type +
          "://" +
          uuid +
          "@example.org:443?security=tls&type=xhttp&path=%2Fstream&mode=" +
          mode,
      ).nodes[0];
      const config = options(p, 17880, 17881);
      const out = config.outbounds[0];
      assert.equal(out.settings.address, "127.0.0.1");
      assert.equal(out.streamSettings.tlsSettings.serverName, "example.org");
      assert.equal(out.streamSettings.xhttpSettings.mode, mode);
      execFileSync(
        "build/nr-xray",
        ["run", "-test", "-format", "json", "-c", "stdin:"],
        { input: JSON.stringify(config), stdio: ["pipe", "ignore", "ignore"] },
      );
    }
  assert.throws(() =>
    parse(
      "vless://" +
        uuid +
        "@example.org:443?type=xhttp&extra=" +
        encodeURIComponent(
          JSON.stringify({ downloadSettings: { address: "invalid" } }),
        ),
    ),
  );
});
test("conditional subscriptions, temporary failures and redirects", async () => {
  const url = "https://example.invalid/profile";
  const steps = [
    new Response(null, { status: 503 }),
    new Response(null, { status: 302, headers: { Location: "/list" } }),
    new Response("http://example.org:8080", { headers: { ETag: '"v1"' } }),
  ];
  const first = await update({ url }, async () => steps.shift());
  assert.equal(first.etag, '"v1"');
  const next = await update(first, async (_, opts) => {
    assert.equal(opts.headers["If-None-Match"], '"v1"');
    return new Response(null, { status: 304 });
  });
  assert.deepEqual(next.nodes, first.nodes);
  await assert.rejects(
    update(
      first,
      async () =>
        new Response(null, {
          status: 302,
          headers: { Location: "https://elsewhere.invalid" },
        }),
    ),
  );
});
test("failing provider and disappeared active node never erase working profiles", async () => {
  const groups = ["A", "B", "C"].map((id) => ({
    id,
    url: "https://example.invalid/" + id,
    ...parse("http://example.org:80#" + id),
  }));
  const state = { group: "C", index: 0, groups };
  const result = await refreshGroups(
    state,
    null,
    true,
    async (url) =>
      new Response(
        url.endsWith("A") ? "broken" : "http://changed.invalid:8080",
      ),
  );
  assert.deepEqual(result, { done: 1, failed: 2 });
  assert.equal(groups[0].nodes[0].server, "example.org");
  assert.equal(groups[1].nodes[0].server, "changed.invalid");
  assert.equal(groups[2].nodes[0].server, "example.org");
});
test("rule module priority, inert script sections, archive and tamper rejection", async () => {
  const mod = moduleFrom(
    "#!name=Demo\n[Rule]\nDOMAIN,example.org,REJECT\nDOMAIN,youtube.com,DIRECT\n[Script]\nDOMAIN,ignored.org,PROXY",
  );
  assert.equal(mod.list.length, 2);
  const state = {
    groups: [
      {
        id: "a",
        name: "Test",
        url: "https://example.invalid/sub",
        ...parse("http://example.org:80"),
      },
    ],
    group: "a",
    index: 0,
    mode: "rules",
    enabled: { YouTube: true },
    modules: [mod],
    imported: parseRules("DOMAIN,example.org,PROXY").list,
  };
  assert.equal(lookup(state, "example.org"), "REJECT");
  assert.equal(lookup(state, "youtube.com"), "NightRay");
  assert.deepEqual(parseRules(serialize(ordered(state))).list, ordered(state));
  mod.enabled = false;
  assert.equal(lookup(state, "example.org"), "NightRay");
  const pw = "synthetic test phrase";
  const encrypted = await seal(state, pw);
  assert.equal(encrypted.includes("example.invalid"), false);
  const result = await open(encrypted, pw);
  assert.equal(result.group, result.groups[0].id);
  assert.equal(result.modules[0].enabled, false);
  assert.equal(result.groups[0].url, state.groups[0].url);
  await assert.rejects(open(encrypted, "incorrect test phrase"));
  encrypted[46] ^= 1;
  await assert.rejects(open(encrypted, pw));
});

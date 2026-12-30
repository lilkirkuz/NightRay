const assert = require("node:assert/strict"),
  test = require("node:test");
const { Health } = require("../health");
const { parse, update } = require("../profiles");
const { parseRules } = require("../rules");
const { lookup } = require("../engine");
const portable = require("../portable");
test("offline interface detection and bounded local crash recovery", () => {
  const h = new Health();
  h.crash(false, 1);
  assert.equal(h.retryAt, 0);
  for (const [t, retry] of [
    [1000, 3000],
    [4000, 8000],
    [9000, 17000],
    [18000, 0],
    [72000, 74000],
  ]) {
    h.crash(true, t);
    assert.equal(h.retryAt, retry);
  }
  h.reset();
  assert.equal(h.retryAt, 0);
  const sample = {
    lan: [{ family: "IPv4", address: "192.0.2.10", internal: false }],
  };
  assert.equal(h.returned(sample), false);
  assert.equal(h.returned({}), false);
  assert.equal(h.returned(sample), true);
  assert.equal(h.returned(sample), false);
  const route = { name: "lan", ip: "192.0.2.10" };
  assert.equal(h.lost(route, { lan: [{ address: route.ip }] }), false);
  assert.equal(h.lost(route, { lan: [{ address: "192.0.2.11" }] }), true);
  assert.equal(h.lost(route, {}), true);
});
test("IPv6 disabled rejects literal addresses ahead of catch-all", () => {
  for (const mode of ["direct", "proxy", "rules"])
    assert.equal(
      lookup({ mode, enabled: {}, ipv6: false }, "2001:db8::1"),
      "REJECT",
    );
  assert.equal(
    lookup({ mode: "direct", enabled: {}, ipv6: true }, "2001:db8::1"),
    "DIRECT",
  );
});
test("malformed fields, duplicate keys, aliases and unrecognized rule modifiers", () => {
  for (const key of [
    'ws-opts: {headers: {Test: "abc\\r\\nxyz"}}',
    "ws-opts: {client-certificate: file}",
    "server: other.org",
    "password: {x: 1}",
    "password: &x [1, *x]",
    "plugin-opts: {script: x}",
  ]) {
    assert.throws(() =>
      parse(
        "proxies: [{type: http, server: example.org, port: 80, " + key + "}]",
      ),
    );
  }
  assert.throws(() => parseRules("DOMAIN,example.org,PROXY,unexpected"));
  assert.throws(() => parseRules("IP-CIDR,192.0.2.0/24,DIRECT,no-resolve,bad"));
});
test("a truncated subscription with parse failures cannot replace working nodes", async () => {
  const source = {
    url: "https://example.invalid/",
    nodes: parse("http://a.example:8080\nhttp://b.example:8080").nodes,
  };
  await assert.rejects(
    update(source, async () => new Response("http://a.example:8080\ninvalid")),
  );
  assert.equal(source.nodes.length, 2);
});
test("encrypted transfer includes credentials only for the chosen features", async () => {
  const state = {
    enabled: {},
    group: "group",
    groups: [
      {
        id: "group",
        name: "Demo",
        url: "https://example.invalid/sub",
        agent: "private-header",
        etag: "private-tag",
        nodes: parse("http://example.org:8080").nodes,
      },
    ],
    record: true,
    onOpen: true,
    syncBase: { store: "private-store" },
  };
  for (const links of [false, true]) {
    const payload = portable.forExport(state, links);
    const file = await portable.seal(payload, "unique sample phrase");
    const data = await portable.open(file, "unique sample phrase");
    assert.equal(!!data.groups[0].url, links);
    assert.equal(data.groups[0].nodes[0].server, "example.org");
    assert.doesNotMatch(
      JSON.stringify(payload),
      /private-header|private-tag|private-store/,
    );
    assert.equal(data.record, false);
    assert.ok(!data.onOpen);
  }
});

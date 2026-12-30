const test = require("node:test"),
  assert = require("node:assert/strict"),
  fs = require("node:fs"),
  os = require("node:os"),
  path = require("node:path"),
  http = require("node:http");
const { parse, update } = require("../profiles"),
  { decide, lookup, Engine, free, config } = require("../engine"),
  { SystemProxy } = require("../system");
const b64 = (s) => Buffer.from(s).toString("base64url");
const uuid = "00000000-0000-4000-8000-000000000001";
const data = { enabled: { YouTube: true }, other: true, mode: "rules" };
test("service routing and boundaries", () => {
  for (const h of ["youtube.com", "a.googlevideo.com", "youtu.be"])
    assert.equal(lookup({ ...data, other: false }, h), "NightRay");
  assert.equal(lookup(data, "api.music.yandex.ru"), "DIRECT");
  assert.equal(lookup({ ...data, other: false }, "notyoutube.com"), "DIRECT");
  assert.deepEqual(decide({ ...data, mode: "direct" }), ["MATCH,DIRECT"]);
  assert.equal(
    lookup(
      { ...data, enabled: {}, custom: { "a.youtube.com": "a.youtube.com" } },
      "a.youtube.com",
    ),
    "DIRECT",
  );
});
const link =
  "vless://" +
  uuid +
  "@example.org:443?type=grpc&security=tls&serviceName=test#Test";
const cases = [
  link,
  "ss://" + b64("aes-256-gcm:demo") + "@example.org:443#SS",
  "ss://" + b64("aes-256-gcm:demo@example.org:443"),
  "ssr://" +
    b64(
      "example.org:443:origin:aes-256-cfb:plain:" +
        b64("demo") +
        "/?remarks=" +
        b64("SSR"),
    ),
  "vmess://" +
    b64(
      JSON.stringify({
        id: uuid,
        port: "443",
        add: "example.org",
        tls: "tls",
        net: "ws",
        path: "/ws",
      }),
    ),
  "tuic://" + uuid + ":demo@example.org:443",
  ...[
    "trojan",
    "socks5s",
    "socks5",
    "http",
    "https",
    "http2",
    "http3",
    "anytls",
    "hy2",
    "hysteria",
    "ssh",
    "relay",
    "snell",
  ].map((x) => x + "://demo@example.org:443"),
  "wg://" +
    encodeURIComponent(Buffer.alloc(32, 1).toString("base64")) +
    "@example.org:443?address=10.0.0.2&publickey=" +
    encodeURIComponent(Buffer.alloc(32, 2).toString("base64")),
];
test("URI and base64 import", () => {
  const { nodes, skipped } = parse(b64(cases.join("\n") + "\nlua://ignored"));
  assert.equal(skipped, 1);
  assert.equal(nodes.length, cases.length);
  assert.equal(nodes[0]["grpc-opts"]["grpc-service-name"], "test");
  assert.equal(nodes[4]["ws-opts"].path, "/ws");
  assert.equal(nodes[7].tls, true);
});
test("core validates each synthetic profile without dialing", () => {
  const bin = path.resolve("build/mihomo");
  for (const p of parse(cases.join("\n")).nodes) {
    const c = config({
      ...data,
      groups: [{ nodes: [p] }],
      index: 0,
      port: 17891,
    });
    const r = require("node:child_process").spawnSync(
      bin,
      [
        "-t",
        "-f",
        "-",
        "-d",
        fs.mkdtempSync(path.join(os.tmpdir(), "nr-profile-")),
      ],
      { input: JSON.stringify(c) },
    );
    assert.equal(r.status, 0, p.type + " " + r.stdout.toString().slice(-240));
  }
});
test("Clash ignores global settings and rejects file references", () => {
  const n = parse(
    "mixed-port: 1\nproxies:\n  - {name: Demo, server: example.org, port: 443, type: http}",
  ).nodes[0];
  assert.equal(n["dialer-proxy"], undefined);
  assert.throws(
    () =>
      parse(
        "proxies: [{server: example.org, port: 443, type: http, dialer-proxy: Other}]",
      ),
    /dialer-proxy/,
  );
  assert.throws(() =>
    parse(
      "proxies: [{type: ssh, server: example.org, port: 22, private-key: local}]",
    ),
  );
});
test("subscription refresh, filter, broken response and limits", async () => {
  const source = {
    url: "https://example.invalid/list",
    filter: "test",
    limit: 1,
  };
  const a = await update(source, async () => new Response(link + "\n" + link));
  assert.equal(a.nodes.length, 1);
  const b = await update(a, async () => new Response(link + "B"));
  assert.equal(a.id, b.id);
  assert.equal(b.nodes[0].name, "TestB");
  await assert.rejects(update(a, async () => new Response("invalid")));
  assert.equal(a.nodes[0].name, "Test");
  await assert.rejects(update({ ...source, url: "http://example.invalid" }));
});
for (const platform of ["darwin", "win32"])
  test("isolated proxy restore " + platform, () => {
    let values =
      platform === "win32"
        ? { ProxyEnable: 0, ProxyServer: "old" }
        : { HTTPEnable: 0, HTTPProxy: "old" };
    const original = { ...values },
      dir = fs.mkdtempSync(path.join(os.tmpdir(), "nr-system-"));
    function instance() {
      const s = new SystemProxy(dir, "", platform, ({ expected, set }) => {
        if (set) {
          assert.deepEqual(values, expected);
          values = set;
        }
        return { service: "test", values };
      });
      s.codec = {
        encryptString: (s) => Buffer.from(s),
        decryptString: (b) => b.toString(),
      };
      return s;
    }
    const s = instance();
    s.enable(18888);
    assert.notDeepEqual(values, original);
    instance().restore();
    assert.deepEqual(values, original);
    s.enable(18888);
    values.extra = 1;
    assert.throws(() => s.restore());
    delete values.extra;
    s.restore();
    values[platform === "win32" ? "ProxyEnable" : "HTTPEnable"] = 1;
    assert.throws(() => s.enable(18888));
  });
test("real HTTP traffic reaches mock proxy or local origin", async (t) => {
  const server = async (name) => {
    const s = http.createServer((req, res) => res.end(name));
    s.on("connect", (_, socket) => {
      socket.write("HTTP/1.1 200 OK\r\n\r\n");
      socket.once("data", () =>
        socket.end(
          "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nproxy",
        ),
      );
    });
    await new Promise((r) => s.listen(0, "127.0.0.1", r));
    t.after(() => s.close());
    return s.address().port;
  };
  const proxy = await server("proxy"),
    origin = await server("direct"),
    port = await free();
  const e = new Engine(
    path.resolve("build/mihomo"),
    fs.mkdtempSync(path.join(os.tmpdir(), "nr-engine-")),
  );
  t.after(() => e.stop());
  const s = {
    ...data,
    other: false,
    port,
    index: 0,
    groups: [{ nodes: [{ type: "http", server: "127.0.0.1", port: proxy }] }],
  };
  const read = (host) =>
    new Promise((resolve, reject) => {
      const target = host + ":" + origin;
      http
        .get(
          {
            host: "127.0.0.1",
            port,
            path: "http://" + target + "/",
            headers: { Host: target },
            agent: false,
          },
          (r) => {
            let body = "";
            r.on("data", (x) => (body += x));
            r.on("end", () => resolve(body));
          },
        )
        .on("error", reject);
    });
  await e.start(s);
  assert.equal(await read("www.youtube.com"), "proxy");
  assert.equal(await read("localhost"), "direct");
  await e.stop();
  s.enabled.localhost = true;
  s.custom = { localhost: "localhost" };
  await e.start(s);
  assert.equal(await read("localhost"), "proxy");
});
test("Shadowrocket rules honor explicit service toggles", () => {
  const r = require("../rules").parseRules(
    "[Rule]\nDOMAIN,example.org,PROXY\nDOMAIN-SUFFIX,example.org,REJECT\nDOMAIN-KEYWORD,music,PROXY\nFINAL,DIRECT\n[Script]\nignored",
  );
  const s = { ...data, imported: r.list, other: r.other };
  assert.equal(lookup(s, "example.org"), "NightRay");
  assert.equal(lookup(s, "a.example.org"), "REJECT");
  assert.equal(lookup(s, "music.yandex.ru"), "DIRECT");
  assert.equal(lookup(s, "songs.test"), "DIRECT");
});
test("sub wrapper and Shadowrocket-style VMess", async () => {
  const a = await update(
    { url: "sub://" + b64("https://example.invalid/sub") },
    async (url) => {
      assert.equal(url, "https://example.invalid/sub");
      return new Response(
        "vmess://" +
          b64("auto:" + uuid + "@example.org:443") +
          "?tls=1&obfs=websocket",
      );
    },
  );
  assert.equal(a.nodes[0].network, "ws");
});
test("single-peer WireGuard file, Reality and bad input", () => {
  const key = Buffer.alloc(32, 3).toString("base64");
  const wg = parse(
    "[Interface]\nAddress = 10.0.0.4/32\nPrivateKey = " +
      key +
      "\n[Peer]\nPublicKey = " +
      key +
      "\nEndpoint = example.org:443",
  ).nodes[0];
  assert.equal(wg.ip, "10.0.0.4");
  const p = parse(
    "vless://" +
      uuid +
      "@example.org:443?security=reality&flow=xtls-rprx-vision&sni=example.org&pbk=" +
      b64(Buffer.alloc(32, 1)) +
      "&sid=1234",
  ).nodes[0];
  assert.equal(p["reality-opts"]["short-id"], "1234");
  assert.equal(p.servername, "example.org");
  assert.throws(() => parse("trojan://example.org:443"));
});

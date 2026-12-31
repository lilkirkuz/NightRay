const test = require("node:test"),
  assert = require("node:assert/strict");
const { target, measure } = require("../path-test"),
  { parse, refreshGroups } = require("../profiles"),
  { options } = require("../transports");
const YAML = require("yaml"),
  http = require("node:http"),
  { execFileSync } = require("node:child_process");
const link =
  "vless://00000000-0000-4000-8000-000000000001@example.org:443?security=tls&type=xhttp&extra=";
const uri = (extra) => link + encodeURIComponent(JSON.stringify(extra));
test("only explicit HTTPS URLs or local fixtures, never credentials", () => {
  assert.equal(target("https://example.org/a", "example.org").pathname, "/a");
  assert.equal(target("http://127.0.0.1:8000", "127.0.0.1").port, "8000");
  for (const u of [
    "http://example.org",
    "https://u:p@example.org/",
    "https://example.org/?a",
    "https://example.org/#",
    "https://127.0.0.1",
    "https://10.2.3.4",
    "https://[::1]",
    "https://server.local",
    "https://localhost",
    "https://0x7f000001",
    "http://127.0.0.1",
    "https://example.org\n/",
  ])
    assert.throws(() => target(u, "example.org"));
});
test("TLS cannot be downgraded by a local CONNECT server", async (t) => {
  const server = http.createServer().on("connect", (_, s) => {
    s.on("error", () => {});
    s.write("HTTP/1.1 200 OK\r\n\r\n");
    s.once("data", () => s.end("HTTP/1.1 204 No Content\r\n\r\n"));
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  const result = await measure(
    server.address().port,
    new URL("https://example.org/"),
    2000,
    new AbortController().signal,
  );
  assert.match(result.error, /TLS/);
});
test("XHTTP safe header and XMUX round trip and Xray core validation", () => {
  const extra = {
    headers: { "X-Test": "demo", "Accept-Language": "ru" },
    xmux: {
      maxConcurrency: "4-8",
      cMaxReuseTimes: 3,
      hMaxRequestTimes: "20-40",
      hMaxReusableSecs: 300,
      hKeepAlivePeriod: -1,
    },
    noGRPCHeader: false,
    xPaddingBytes: "10-20",
  };
  const node = parse(uri(extra)).nodes[0];
  const restored = parse(YAML.stringify({ proxies: [node] })).nodes[0];
  assert.deepEqual(restored, node);
  const cfg = options(restored, 17886);
  assert.deepEqual(cfg.outbounds[0].streamSettings.xhttpSettings, {
    path: "/",
    host: "example.org",
    mode: "auto",
    ...extra,
  });
  execFileSync(
    "build/nr-xray",
    ["run", "-test", "-format", "json", "-c", "stdin:"],
    { input: JSON.stringify(cfg), stdio: ["pipe", "ignore", "ignore"] },
  );
});
test("unsupported transports, overrides and malformed metadata fail closed without values", async () => {
  const bad = uri({ downloadSettings: { address: "private" } });
  for (const entry of [
    bad,
    ...[
      { headers: { Host: "private" } },
      { headers: { "X-a": "a\r\nb" } },
      { headers: { "X-b": "a", "x-B": "b" } },
      { xmux: { maxConnections: 1, maxConcurrency: 1 } },
      { xmux: { maxConnections: "5-1" } },
      { xmux: { hKeepAlivePeriod: -2 } },
      { xmux: { private: 1 } },
      { xPaddingBytes: "99-1" },
      { private: "private" },
    ].map(uri),
    link + "%7B%7D&type=tcp",
    "http://example.org:8080?private=private",
    "proxies: [{type: http, server: example.org, port: 80, private: private}]",
  ])
    assert.throws(
      () => parse(entry),
      (e) => !e.message.includes("private") && e.message.includes("Параметр"),
    );
  const old = {
    id: "g",
    url: "https://example.invalid/s",
    nodes: parse("http://example.org:8080").nodes,
  };
  const result = await refreshGroups(
    { groups: [old] },
    "g",
    false,
    async () => new Response(bad),
  );
  assert.equal(result.failed, 1);
  assert.equal(old.nodes[0].type, "http");
  assert.match(old.issues[0], /downloadSettings/);
});

test("loopback HTTPS verifies the certificate and sends HEAD only inside CONNECT", async (t) => {
  const tls = require("node:tls"),
    https = require("node:https"),
    net = require("node:net"),
    fs = require("node:fs"),
    path = require("node:path");
  const dir = fs.mkdtempSync(
    path.join(require("node:os").tmpdir(), "nr-path-tls-"),
  );
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, "leaf.pem"),
    key = path.join(dir, "key.pem");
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
      "/CN=fixture.example",
      "-addext",
      "subjectAltName=DNS:fixture.example",
      "-addext",
      "basicConstraints=CA:FALSE",
      "-keyout",
      key,
      "-out",
      file,
    ],
    { stdio: "ignore" },
  );
  const cert = fs.readFileSync(file),
    seen = [];
  const origin = https.createServer(
    { cert, key: fs.readFileSync(key) },
    (req, res) => {
      seen.push([req.method, req.headers.host, req.url]);
      res.writeHead(204);
      res.end();
    },
  );
  const proxy = http.createServer().on("connect", (req, socket) => {
    assert.equal(req.url, "fixture.example:443");
    const remote = net.connect(origin.address().port, "127.0.0.1", () => {
      socket.write("HTTP/1.1 200 OK\r\n\r\n");
      remote.pipe(socket).pipe(remote);
    });
    socket.on("error", () => remote.destroy());
    remote.on("error", () => socket.destroy());
    socket.on("close", () => remote.destroy());
  });
  for (const s of [origin, proxy]) {
    await new Promise((resolve) => s.listen(0, "127.0.0.1", resolve));
    t.after(() => s.close());
  }
  const probe = () =>
    measure(
      proxy.address().port,
      new URL("https://fixture.example/ok"),
      2000,
      new AbortController().signal,
    );
  assert.ok((await probe()).error);
  assert.deepEqual(seen, []);
  // Trust this single synthetic leaf only on the next client socket. No host trust changes.
  const connect = tls.connect;
  t.mock.method(
    tls,
    "connect",
    (opts, cb) => {
      assert.equal(opts.rejectUnauthorized, true);
      return connect({ ...opts, ca: cert }, cb);
    },
    { times: 1 },
  );
  assert.equal((await probe()).status, 204);
  assert.deepEqual(seen, [["HEAD", "fixture.example", "/ok"]]);
});

test("split XHTTP preserves Host and SNI on a separate physical relay, validates TLS and REALITY in Xray", () => {
  const base = {
    network: "xhttp",
    address: "down.example.org",
    port: 8443,
    xhttpSettings: { path: "/", headers: { "X-Test": "demo" } },
  };
  for (const auth of [
    {
      security: "tls",
      tlsSettings: {
        serverName: "cdn.example.org",
        alpn: ["h2"],
        fingerprint: "chrome",
      },
    },
    {
      security: "reality",
      realitySettings: {
        serverName: "cdn.example.org",
        publicKey: Buffer.alloc(32, 7).toString("base64url"),
        shortId: "01ab",
        fingerprint: "chrome",
      },
    },
  ]) {
    const extra = {
      downloadSettings: { ...base, ...auth },
      scMaxEachPostBytes: "1000000-2000000",
      noSSEHeader: true,
    };
    const p = parse(uri(extra)).nodes[0];
    assert.deepEqual(parse(YAML.stringify({ proxies: [p] })).nodes[0], p);
    assert.throws(() => options(p, 17001, 17002), /downloadSettings/);
    const config = options(p, 17001, 17002, 17003);
    const down =
      config.outbounds[0].streamSettings.xhttpSettings.downloadSettings;
    assert.equal(down.port, 17003);
    assert.equal(down.address, "127.0.0.1");
    assert.equal(down.xhttpSettings.host, "cdn.example.org");
    assert.equal(
      (down.tlsSettings || down.realitySettings).serverName,
      "cdn.example.org",
    );
    assert.equal(p["xhttp-opts"].downloadSettings.address, base.address);
    execFileSync(
      "build/nr-xray",
      ["run", "-test", "-format", "json", "-c", "stdin:"],
      { input: JSON.stringify(config), stdio: ["pipe", "ignore", "ignore"] },
    );
  }
  const good = { ...base, security: "tls" };
  for (const patch of [
    { security: "none" },
    { address: "127.0.0.1" },
    { network: "tcp" },
    { port: 0 },
    { sockopt: {} },
    { tlsSettings: { allowInsecure: true } },
    { xhttpSettings: { downloadSettings: good } },
    { xhttpSettings: { path: "/other" } },
  ])
    assert.throws(() =>
      parse(uri({ downloadSettings: { ...good, ...patch } })),
    );
  assert.throws(() =>
    parse(uri({ downloadSettings: good }) + "&mode=stream-one"),
  );
});

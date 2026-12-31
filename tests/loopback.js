// Run separately with the upstream test servers in build/. No public servers.
const test = require("node:test"),
  assert = require("node:assert/strict");
const fs = require("node:fs"),
  path = require("node:path"),
  os = require("node:os"),
  http = require("node:http");
const { spawn, execFileSync } = require("node:child_process");
const { X509Certificate } = require("node:crypto");
const { parse } = require("../profiles"),
  { Engine, free } = require("../engine");
const id = "00000000-0000-4000-8000-000000000001";
for (const bind of [false, true])
  for (const kind of ["brook", "juicity", "xhttp", "split"])
    test(
      kind +
        (bind ? " via physical relay" : "") +
        " through NightRay to a local HTTP endpoint",
      { timeout: 18000 },
      async (t) => {
        const directory = fs.mkdtempSync(path.join(os.tmpdir(), "nr-test-"));
        const origin = http.createServer((req, res) =>
          res.end("local response"),
        );
        await new Promise((r) => origin.listen(0, "127.0.0.1", r));
        t.after(() => origin.close());
        const remote = await free(),
          address = "127.0.0.1:" + remote;
        let server, link;
        let received = 0;
        if (kind === "xhttp" || kind === "split") {
          const net = require("node:net");
          let downloadSettings;
          if (kind === "split") {
            const forward = net.createServer((client) => {
              const upstream = net.connect(remote, "127.0.0.1");
              client.on("error", () => upstream.destroy());
              upstream.on("error", () => client.destroy());
              client.on("close", () => upstream.destroy());
              upstream.on("data", (chunk) => (received += chunk.length));
              client.pipe(upstream).pipe(client);
            });
            await new Promise((resolve) =>
              forward.listen(0, "127.0.0.1", resolve),
            );
            t.after(() => forward.close());
            downloadSettings = {
              network: "xhttp",
              address: "127.0.0.1",
              port: forward.address().port,
              security: "none",
              xhttpSettings: { path: "/nr", headers: { "X-Test": "download" } },
            };
          }
          server = spawn(
            "build/nr-xray",
            ["run", "-c", "stdin:", "-format", "json"],
            { stdio: ["pipe", "ignore", "ignore"] },
          );
          server.stdin.end(
            JSON.stringify({
              log: { loglevel: "none" },
              inbounds: [
                {
                  listen: "127.0.0.1",
                  port: remote,
                  protocol: "vless",
                  settings: { clients: [{ id }], decryption: "none" },
                  streamSettings: {
                    network: "xhttp",
                    xhttpSettings: { path: "/nr" },
                  },
                },
              ],
              outbounds: [
                {
                  protocol: "freedom",
                  settings: {
                    firewall: [
                      {
                        action: "allow",
                        ip: ["127.0.0.1/32"],
                        port: String(origin.address().port),
                      },
                      { action: "block" },
                    ],
                  },
                },
              ],
            }),
          );
          link =
            "vless://" +
            id +
            "@" +
            address +
            "?type=xhttp&path=%2Fnr&mode=packet-up&security=none&extra=" +
            encodeURIComponent(
              JSON.stringify({
                downloadSettings,
                noSSEHeader: true,
                scMaxEachPostBytes: 1000000,
                scMinPostsIntervalMs: "10-20",
                scMaxBufferedPosts: 24,
                headers: { "X-Test": "synthetic" },
                xmux: { maxConnections: 2, hMaxRequestTimes: "20-40" },
              }),
            );
        } else if (kind === "brook") {
          server = spawn(
            "build/brook_darwin_arm64",
            ["server", "--listen", address, "--password", "demo"],
            { stdio: "ignore" },
          );
          link =
            "brook://server?server=" +
            encodeURIComponent(address) +
            "&password=demo";
        } else {
          const key = path.join(directory, "key.pem"),
            cert = path.join(directory, "cert.pem"),
            file = path.join(directory, "config.json");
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
              "-keyout",
              key,
              "-out",
              cert,
            ],
            { stdio: "ignore" },
          );
          const pin = new X509Certificate(
            fs.readFileSync(cert),
          ).fingerprint256.replaceAll(":", "");
          fs.writeFileSync(
            file,
            JSON.stringify({
              listen: address,
              users: { [id]: "demo" },
              certificate: cert,
              private_key: key,
              congestion_control: "bbr",
              log_level: "error",
            }),
            { mode: 0o600 },
          );
          t.after(() => {
            for (const f of [file, cert, key]) fs.unlinkSync(f);
          });
          server = spawn("build/juicity-server", ["run", "-c", file], {
            stdio: "ignore",
          });
          link =
            "juicity://" +
            id +
            ":demo@" +
            address +
            "?sni=localhost&pinned_certchain_sha256=" +
            pin;
        }
        t.after(() => server.kill());
        // Wait for the specific local server to bind instead of assuming startup time.
        const proto = kind === "juicity" ? "UDP" : "TCP";
        let listening = false;
        for (let i = 0; i < 60 && server.exitCode === null; i++) {
          try {
            const sockets = execFileSync(
              "lsof",
              [
                "-nP",
                "-a",
                "-p",
                String(server.pid),
                "-i" + proto + ":" + remote,
              ],
              { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] },
            );
            if (
              sockets.includes(address) &&
              (proto === "UDP" || sockets.includes("(LISTEN)"))
            ) {
              listening = true;
              break;
            }
          } catch {}
          await new Promise((r) => setTimeout(r, 80));
        }
        assert.ok(listening, "Local fixture did not bind");
        assert.equal(server.exitCode, null);
        const port = await free();
        const engine = new Engine(
          path.resolve(process.env.NR_TEST_RESOURCES || "build", "mihomo"),
          directory,
        );
        if (bind) engine.egress = { name: "lo0", servers: ["192.0.2.1"] };
        t.after(() => engine.stop());
        await engine.start({
          port,
          index: 0,
          groups: [parse(link)],
          enabled: {},
          mode: "proxy",
        });
        const target = "127.0.0.1:" + origin.address().port;
        const response = await new Promise((ok, fail) => {
          const req = http.get(
            {
              host: "127.0.0.1",
              port,
              path: "http://" + target + "/",
              headers: { Host: target },
              agent: false,
              signal: AbortSignal.timeout(7000),
            },
            (res) => {
              let body = "";
              res.on("data", (b) => (body += b));
              res.on("end", () => ok(body));
            },
          );
          req.on("error", fail);
        });
        assert.equal(response, "local response");
        if (kind === "split")
          assert.ok(received > 0, "download endpoint received no reply");
        server.kill();
        await new Promise((r) => setTimeout(r, 150));
        // Verify the proxy rule was active, not a fallback to a direct socket.
        const rules = await engine.api("/rules");
        assert.equal(rules.rules.at(-1).proxy, "NightRay");
      },
    );

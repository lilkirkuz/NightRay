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
for (const kind of ["brook", "juicity"])
  test(
    kind + " through NightRay to a local HTTP endpoint",
    { timeout: 18000 },
    async (t) => {
      const directory = fs.mkdtempSync(path.join(os.tmpdir(), "nr-test-"));
      const origin = http.createServer((req, res) => res.end("local response"));
      await new Promise((r) => origin.listen(0, "127.0.0.1", r));
      t.after(() => origin.close());
      const remote = await free(),
        address = "127.0.0.1:" + remote;
      let server, link;
      if (kind === "brook") {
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
      await new Promise((r) => setTimeout(r, 400));
      assert.equal(server.exitCode, null);
      const port = await free();
      const engine = new Engine(path.resolve("build/mihomo"), directory);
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
      server.kill();
      await new Promise((r) => setTimeout(r, 150));
      // Verify the proxy rule was active, not a fallback to a direct socket.
      const rules = await engine.api("/rules");
      assert.equal(rules.rules.at(-1).proxy, "NightRay");
    },
  );

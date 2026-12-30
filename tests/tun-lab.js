// Only run from tests/tun-lab.sh in a disposable network namespace.
const assert = require("node:assert/strict"),
  net = require("node:net"),
  http = require("node:http");
const { spawn, execFileSync } = require("node:child_process");
const { Tunnel } = require("./tunnel");
const fs = require("node:fs");
const ip = (...args) => execFileSync("ip", args, { encoding: "utf8" }).trim();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function main() {
  assert.equal(process.platform, "linux");
  assert.ok(fs.existsSync("/.dockerenv") && process.env.NR_LAB === "isolated");
  assert.equal(ip("route"), "");
  assert.equal(ip("-6", "route", "show", "default"), "");
  ip("link", "add", "phy0", "type", "dummy");
  ip("link", "set", "phy0", "up");
  ip("addr", "add", "192.0.2.2/24", "dev", "phy0");
  ip("route", "add", "default", "dev", "phy0");
  const snapshot = () => [
    ip("route"),
    ip("rule"),
    Object.keys(require("os").networkInterfaces()).sort(),
  ];
  const before = snapshot();
  const peers = [];
  const socks = net.createServer((sock) => {
    sock.on("error", () => {});
    sock.once("data", (hello) => {
      if (hello[0] !== 5) return sock.destroy();
      sock.write(Buffer.from([5, 0]));
      sock.once("data", (target) => {
        if (target[1] !== 1) return sock.destroy();
        peers.push(
          target[3] === 1
            ? [...target.subarray(4, 8)].join(".")
            : target.subarray(5, 5 + target[4]).toString(),
        );
        sock.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 1, 2]));
        sock.once("data", () =>
          sock.end(
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\ntunok",
          ),
        );
      });
    });
  });
  await new Promise((r) => socks.listen(0, "127.0.0.1", r));
  const t = new Tunnel("/lab", (bin, args, fail) => {
    const child = spawn(bin, args, { stdio: "inherit" });
    child.once("exit", fail);
    child.once("error", fail);
  });
  const { Engine, free } = require("./engine");
  const engine = new Engine("/lab/mihomo", "/tmp");
  const id = "00000000-0000-4000-8000-000000000001";
  const port = await free();
  const server = spawn(
    "/lab/nr-xray",
    ["run", "-c", "stdin:", "-format", "json"],
    { stdio: ["pipe", "ignore", "inherit"] },
  );
  server.stdin.end(
    JSON.stringify({
      inbounds: [
        {
          listen: "127.0.0.1",
          port,
          protocol: "vless",
          settings: { clients: [{ id }], decryption: "none" },
          streamSettings: { network: "xhttp", xhttpSettings: { path: "/nr" } },
        },
      ],
      outbounds: [
        {
          protocol: "socks",
          settings: { address: "127.0.0.1", port: socks.address().port },
        },
      ],
    }),
  );
  const local = await free();
  engine.egress = { name: "phy0", servers: ["192.0.2.1"] };
  try {
    await engine.start({
      port: local,
      index: 0,
      enabled: {},
      mode: "proxy",
      groups: [
        {
          nodes: [
            {
              type: "vless",
              uuid: id,
              server: "127.0.0.1",
              port,
              network: "xhttp",
              "xhttp-opts": { path: "/nr", mode: "packet-up" },
            },
          ],
        },
      ],
    });
    for (const crash of [false, true]) {
      await t.start(crash ? local : socks.address().port, "192.0.2.1", crash);
      assert.notDeepEqual(snapshot(), before);
      if (!crash) await sleep(2600);
      const body = await new Promise((resolve, reject) =>
        http
          .get(
            "http://203.0.113.9:8081/",
            { agent: false, signal: AbortSignal.timeout(5000) },
            (res) => {
              let body = "";
              res.on("data", (b) => (body += b));
              res.on("end", () => resolve(body));
            },
          )
          .on("error", reject),
      );
      assert.equal(body, "tunok");
      assert.equal(peers.at(-1), "203.0.113.9");
      if (crash) {
        t.socket.destroy();
        await t.closing;
      } else await t.stop();
      for (
        let i = 0;
        i < 40 && JSON.stringify(snapshot()) !== JSON.stringify(before);
        i++
      )
        await sleep(100);
      assert.deepEqual(snapshot(), before);
      console.log(
        crash ? "Mihomo + relay + XHTTP, channel loss" : "explicit stop",
        "HTTP over TUN, restored routes, rules and interfaces",
      );
    }
  } finally {
    server.kill();
    await engine.stop();
    socks.close();
    await t.stop();
  }
}
main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});

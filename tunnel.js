const net = require("node:net");
const os = require("node:os");
const dns = require("node:dns");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { randomBytes } = require("node:crypto");
const { createInterface } = require("node:readline");

// Select the existing physical egress before the tunnel changes the default route.
// UDP connect only selects a route, it does not send a packet.
async function egress() {
  const socket = require("node:dgram").createSocket("udp4");
  try {
    await new Promise((ok, fail) => {
      socket.on("error", fail);
      socket.connect(443, "192.0.2.1", ok);
    });
    const ip = socket.address().address;
    const name = Object.entries(os.networkInterfaces()).find(([, items]) =>
      items?.some((i) => !i.internal && i.address === ip),
    )?.[0];
    const servers = dns
      .getServers()
      .filter(
        (s) =>
          net.isIPv4(s) && !s.startsWith("127.") && !s.startsWith("198.18."),
      );
    if (
      !name ||
      /^(utun|tun|tap|wg|ppp|ipsec)|vpn|wireguard/i.test(name) ||
      !servers.length
    )
      throw Error("No physical route");
    return { name, servers, ip };
  } finally {
    socket.close();
  }
}
function elevate(bin, args, fail) {
  let p;
  if (process.platform === "darwin") {
    const script =
      'on run argv\nset cmd to quoted form of (item 1 of argv)\nrepeat with i from 2 to count of argv\nset cmd to cmd & " " & quoted form of (item i of argv)\nend repeat\ndo shell script cmd with administrator privileges\nend run';
    p = spawn("/usr/bin/osascript", ["-e", script, bin, ...args], {
      stdio: "ignore",
    });
  } else if (process.platform === "win32") {
    const source =
      "Start-Process -FilePath '" +
      bin.replaceAll("'", "''") +
      "' -ArgumentList '" +
      args.join(" ") +
      "' -Verb RunAs -Wait -ErrorAction Stop";
    p = spawn(
      path.join(
        process.env.SystemRoot,
        "System32",
        "WindowsPowerShell",
        "v1.0",
        "powershell.exe",
      ),
      [
        "-NoProfile",
        "-NonInteractive",
        "-EncodedCommand",
        Buffer.from(source, "utf16le").toString("base64"),
      ],
      { windowsHide: true, stdio: "ignore" },
    );
  } else throw Error();
  p.once("error", fail);
  p.once("exit", fail);
}
class Tunnel {
  constructor(base, launch = elevate) {
    this.bin = path.join(
      base,
      "nr-tunnel" + (process.platform === "win32" ? ".exe" : ""),
    );
    this.launch = launch;
  }
  get active() {
    return !!this.socket;
  }
  async start(port, resolver, ipv6 = true) {
    if (!net.isIPv4(resolver)) throw Error();
    if (
      this.active ||
      this.pending ||
      !Number.isInteger(port) ||
      port < 1024 ||
      port > 65535
    )
      throw Error();
    const token = randomBytes(32).toString("hex");
    return new Promise((resolve, reject) => {
      const server = net.createServer();
      let done = false;
      const finish = (err) => {
        if (done) return;
        done = true;
        clearTimeout(timer);
        this.pending = null;
        server.close();
        if (err) {
          this.socket?.destroy();
          this.socket = null;
          reject(err);
        } else resolve();
      };
      const fail = () => finish(Error("Tunnel start failed"));
      const timer = setTimeout(fail, 60000);
      this.pending = fail;
      server.on("error", fail);
      server.on("connection", (sock) => {
        sock.setTimeout(4000, () => sock.destroy());
        sock.on("error", () => sock.destroy());
        let beat,
          last = Date.now(),
          stopped = false,
          bytes = 0;
        sock.on("data", (b) => {
          if ((bytes += b.length) > 256) sock.destroy();
        });
        sock.once("close", () => {
          clearInterval(beat);
          if (this.socket !== sock) return;
          this.socket = null;
          if (!done) fail();
          this.closed?.(stopped);
        });
        const lines = createInterface({ input: sock });
        lines.on("error", () => sock.destroy());
        lines.on("line", (text) => {
          if (!this.socket && !done && text === token) {
            this.socket = sock;
            sock.setTimeout(12000);
            this.closing = new Promise((r) => {
              this.closed = r;
            });
            sock.write((ipv6 ? "start " : "start4 ") + resolver + "\n");
            beat = setInterval(
              () =>
                Date.now() - last > 12000
                  ? sock.destroy()
                  : sock.write("ping\n"),
              2000,
            );
          } else if (this.socket === sock && text === "pong") {
            bytes = 0;
            last = Date.now();
          } else if (this.socket === sock && text === "ready") {
            last = Date.now();
            finish();
          } else if (this.socket === sock && text === "stopped") stopped = true;
          else sock.destroy();
        });
      });
      server.listen(0, "127.0.0.1", () => {
        try {
          this.launch(
            this.bin,
            [String(server.address().port), String(port), token],
            fail,
          );
        } catch {
          fail();
        }
      });
    });
  }
  async stop() {
    this.pending?.();
    if (!this.socket) return;
    const sock = this.socket;
    sock.write("stop\n");
    const timer = setTimeout(() => sock.destroy(), 8000);
    try {
      if (!(await this.closing)) throw Error("Unconfirmed shutdown");
    } finally {
      clearTimeout(timer);
    }
  }
}
module.exports = { Tunnel, egress };

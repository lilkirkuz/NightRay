const { spawn } = require("node:child_process"),
  net = require("node:net"),
  { randomBytes } = require("node:crypto");
const transports = require("./transports"),
  path = require("node:path");
const services = {
  YouTube:
    "youtube.com youtu.be youtube-nocookie.com googlevideo.com ytimg.com youtubei.googleapis.com youtube.googleapis.com yt3.ggpht.com",
  "Яндекс Музыка":
    "music.yandex.ru music.yandex.com music.yandex.kz music.yandex.by music.yandex.uz music.yandex.net",
  Telegram: "telegram.org telegram.me t.me telegra.ph telegram-cdn.org",
  Discord: "discord.com discord.gg discordapp.com discordapp.net discord.media",
  Instagram: "instagram.com cdninstagram.com",
  Spotify: "spotify.com scdn.co spotifycdn.com",
  Netflix: "netflix.com nflxvideo.net nflximg.net nflxso.net",
  ChatGPT: "chatgpt.com openai.com oaistatic.com oaiusercontent.com",
  TikTok: "tiktok.com tiktokcdn.com tiktokv.com",
  Twitch: "twitch.tv ttvnw.net jtvnw.net",
  GitHub: "github.com githubusercontent.com githubassets.com",
  VK: "vk.com vk.ru vkuseraudio.net vkvideo.ru",
};
function decide(state) {
  const list = Object.entries({ ...services, ...state.custom }).flatMap(
    ([name, domains]) =>
      domains.split(" ").map((d) => [d, !!state.enabled[name]]),
  );
  list.sort((a, b) => b[0].length - a[0].length);
  const policy = (on) => (on ? "NightRay" : "DIRECT");
  const fallback =
    state.mode === "rules" ? state.other : state.mode === "proxy";
  const extra =
    state.mode === "rules"
      ? require("./rules")
          .ordered(state)
          .map((r) => r.join(","))
      : [];
  return [
    ...(state.ipv6 === false ? ["IP-CIDR6,::/0,REJECT,no-resolve"] : []),
    ...(state.mode === "rules"
      ? list.map(([domain, on]) => "DOMAIN-SUFFIX," + domain + "," + policy(on))
      : []),
    ...extra,
    "MATCH," + policy(fallback),
  ];
}
function lookup(state, host) {
  for (const rule of decide(state)) {
    const [type, dest, via] = rule.split(",");
    if (type === "MATCH") return dest;
    if (type === "IP-CIDR" || type === "IP-CIDR6") {
      if (net.isIP(host) === (type === "IP-CIDR" ? 4 : 6)) {
        const ranges = new net.BlockList(),
          [address, bits] = dest.split("/"),
          family = net.isIPv6(host) ? "ipv6" : "ipv4";
        ranges.addSubnet(address, Number(bits), family);
        if (ranges.check(host, family)) return via;
      }
      continue;
    }
    if (
      type === "DOMAIN-KEYWORD"
        ? host.includes(dest)
        : host === dest ||
          (type === "DOMAIN-SUFFIX" && host.endsWith("." + dest))
    )
      return via;
  }
}
function config(s) {
  const g = s.groups.find((g) => g.id === s.group),
    p = g?.nodes[s.index];
  if (!p) throw Error("Missing selection");
  return {
    "mixed-port": s.port,
    "allow-lan": false,
    "bind-address": "127.0.0.1",
    "log-level": "silent",
    mode: "rule",
    ipv6: s.ipv6,
    "tcp-concurrent": true,
    profile: { "store-selected": false, "store-fake-ip": false },
    "find-process-mode": "off",
    proxies: [
      { ...p, name: "NightRay", udp: g.udp ?? p.udp, tfo: g.tfo ?? p.tfo },
    ],
    rules: decide(s),
  };
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function free(port = 0) {
  const server = net.createServer();
  return new Promise((resolve, reject) =>
    server.on("error", reject).listen(port, "127.0.0.1", () => {
      const p = server.address().port;
      server.close(() => resolve(p));
    }),
  );
}
class Engine {
  constructor(bin, dir) {
    this.bin = bin;
    this.dir = dir;
  }
  async api(path, method = "GET", body) {
    const r = await fetch(this.url + path, {
      method,
      redirect: "error",
      body,
      headers: {
        Authorization: "Bearer " + this.secret,
        "Content-Type": "application/json",
      },
      signal: AbortSignal.timeout(5000),
    });
    if (!r.ok) throw Error("Core request failed");
    return r.status === 204 ? null : r.json();
  }
  async start(s) {
    const c = config(s);
    await free(s.port);
    if (this.egress) {
      c["interface-name"] = this.egress.name;
      c.dns = {
        enable: true,
        "enhanced-mode": "redir-host",
        nameserver: this.egress.servers,
        "proxy-server-nameserver": this.egress.servers,
        ipv6: s.ipv6,
      };
    }
    const addr = "127.0.0.1:" + (await free());
    this.url = "http://" + addr;
    this.secret = randomBytes(32).toString("hex");
    let adapter;
    if (transports.external(c.proxies[0])) {
      const port = await free();
      // External clients connect only to loopback under TUN. This relay forces
      // the remote hop onto the physical interface, outside all user rules.
      let relay, downRelay;
      if (this.egress) {
        const remote = c.proxies[0];
        c.tunnels = [];
        async function addRelay(host, remotePort) {
          const listen = await free();
          if ([s.port, port, relay, +addr.split(":")[1]].includes(listen))
            throw Error();
          c.tunnels.push({
            network: ["tcp", "udp"],
            address: "127.0.0.1:" + listen,
            target:
              (net.isIPv6(host) ? "[" + host + "]" : host) + ":" + remotePort,
            proxy: "Physical",
          });
          return listen;
        }
        relay = await addRelay(remote.server, remote.port);
        const down = remote["xhttp-opts"]?.downloadSettings;
        if (down) downRelay = await addRelay(down.address, down.port);
      }
      adapter = await transports.startAdapter(
        path.dirname(this.bin),
        c.proxies[0],
        port,
        relay,
        downRelay,
      );
      c.proxies = [
        {
          type: "socks5",
          name: "NightRay",
          server: "127.0.0.1",
          port,
          udp: c.proxies[0].udp ?? true,
        },
      ];
      if (relay)
        c.proxies.push({
          name: "Physical",
          type: "direct",
          "interface-name": this.egress.name,
        });
    }
    const child = spawn(this.bin, ["-d", this.dir, "-f", "-"], {
      stdio: ["pipe", "ignore", "ignore"],
      windowsHide: true,
    });
    this.child = child;
    adapter?.once("exit", () => {
      if (this.child === child) child.kill();
    });
    const clear = () => {
      adapter?.kill();
      if (this.child === child) {
        this.child = null;
        if (this.ready === child && this.stopping !== child) this.onCrash?.();
        if (this.ready === child) this.ready = null;
      }
    };
    child.on("error", clear);
    child.on("exit", clear);
    child.stdin.on("error", () => {});
    child.stdin.end(
      JSON.stringify({
        ...c,
        "external-controller": addr,
        secret: this.secret,
      }),
    );
    const deadline = Date.now() + 7000;
    while (this.child === child && Date.now() < deadline) {
      await sleep(80);
      try {
        if ((await this.api("/configs"))["mixed-port"] === s.port) {
          await new Promise((resolve, reject) => {
            const sock = net.connect(s.port, "127.0.0.1", () => {
              sock.destroy();
              resolve();
            });
            sock.setTimeout(1000, () => sock.destroy(Error("Timeout")));
            sock.on("error", reject);
          });
          if (this.child !== child) throw Error();
          this.ready = child;
          this.since = Date.now();
          return;
        }
      } catch {}
    }
    await this.stop();
    throw Error("Core startup failed");
  }
  async stop() {
    const child = this.child;
    if (!child) return;
    this.stopping = child;
    await new Promise((resolve) => {
      child.once("exit", resolve);
      child.kill();
      setTimeout(() => {
        if (this.child === child) child.kill("SIGKILL");
        resolve();
      }, 1200).unref();
    });
    if (this.child === child) this.child = null;
    this.stopping = null;
    this.ready = null;
  }
}
module.exports = { services, decide, lookup, config, Engine, free };

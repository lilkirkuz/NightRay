const { spawn } = require("node:child_process");
const net = require("node:net"),
  path = require("node:path");
const { setTimeout: sleep } = require("node:timers/promises");
const external = (p) =>
  p?.network === "xhttp" || p?.type === "brook" || p?.type === "juicity";
const kinds = {
  server: "tcp",
  wsserver: "ws",
  wssserver: "wss",
  quicserver: "quic",
};
function parseLink(raw) {
  const u = new URL(raw),
    q = u.searchParams,
    name =
      decodeURIComponent(u.hash.slice(1)) || q.get("name") || q.get("remarks");
  if (u.protocol === "juicity:") {
    const encoded = q.get("pinned_certchain_sha256");
    if (q.get("allow_insecure") === "1" && !encoded) throw Error();
    if (encoded && !/^(?:[0-9a-f]{64}|[a-z0-9+/_-]{43}=?)$/i.test(encoded))
      throw Error();
    const pin = encoded
      ? encoded.length === 64
        ? encoded
        : Buffer.from(encoded, "base64url").toString("hex")
      : undefined;
    return {
      type: "juicity",
      pin,
      server: u.hostname.replace(/^\[|\]$/g, ""),
      port: u.port,
      uuid: decodeURIComponent(u.username),
      password: decodeURIComponent(u.password),
      sni: q.get("sni") || u.hostname,
      congestion: q.get("congestion_control") || "bbr",
      name,
    };
  }
  const kind = u.hostname,
    transport = kinds[kind];
  if (
    !Object.hasOwn(kinds, kind) ||
    q.get("insecure") === "true" ||
    q.has("ca") ||
    q.has("address")
  )
    throw Error();
  const dest = new URL((kind === "server" ? "tcp://" : "") + q.get(kind));
  if (
    dest.protocol !== transport + ":" ||
    dest.username ||
    dest.password ||
    dest.search ||
    dest.hash
  )
    throw Error();
  return {
    type: "brook",
    server: dest.hostname.replace(/^\[|\]$/g, ""),
    port: dest.port || { ws: 80, wss: 443 }[transport],
    password: q.get("password"),
    network: transport,
    endpoint: dest.pathname || "/ws",
    name,
  };
}
function validate(p) {
  if (
    !p.password ||
    typeof p.password !== "string" ||
    !/^[a-z0-9.:_-]+$/i.test(p.server)
  )
    throw Error();
  if (p.type === "juicity") {
    if (p.pin && !/^[a-f0-9]{64}$/i.test(p.pin)) throw Error();
    if (
      !/^[a-f0-9]{8}(-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(p.uuid) ||
      !["bbr", "cubic", "new_reno"].includes(p.congestion || "bbr") ||
      p.pinned_certchain_sha256 ||
      p.allow_insecure
    )
      throw Error();
  } else if (
    !Object.values(kinds).includes(p.network || "tcp") ||
    (p.endpoint && !/^\/[^?#\s]*$/.test(p.endpoint))
  )
    throw Error();
}
function options(p, port, relay, downRelay) {
  if (p.network === "xhttp")
    return require("./xhttp").xray(p, port, relay, downRelay);
  const local = relay ? "127.0.0.1:" + relay : null;
  validate(p);
  if (p.type === "juicity")
    return {
      port,
      pin: p.pin,
      remotePort: relay || p.port,
      server: relay ? "127.0.0.1" : p.server,
      uuid: p.uuid,
      password: p.password,
      sni: p.sni || p.server,
      congestion: p.congestion || "bbr",
    };
  const kind = Object.keys(kinds).find(
    (k) => kinds[k] === (p.network || "tcp"),
  );
  const address =
    (p.server.includes(":") ? "[" + p.server + "]" : p.server) + ":" + p.port;
  const target =
    kind === "server"
      ? local || address
      : p.network + "://" + address + (p.endpoint || "/ws");
  return {
    port,
    link:
      "brook://" +
      kind +
      "?" +
      new URLSearchParams({
        [kind]: target,
        password: p.password,
        ...(local && kind !== "server" ? { address: local } : {}),
      }),
  };
}
async function startAdapter(dir, p, port, relay, downRelay) {
  if (!external(p)) throw Error();
  const data = options(p, port, relay, downRelay),
    xhttp = p.network === "xhttp";
  const bin = path.join(
    dir,
    "nr-" +
      (xhttp ? "xray" : p.type) +
      (process.platform === "win32" ? ".exe" : ""),
  );
  const child = spawn(
    bin,
    xhttp ? ["run", "-c", "stdin:", "-format", "json"] : [],
    {
      stdio: ["pipe", "ignore", "ignore"],
      windowsHide: true,
    },
  );
  let failed = false;
  child.once("error", () => {
    failed = true;
  });
  child.stdin.on("error", () => {
    failed = true;
  });
  if (xhttp) child.stdin.end(JSON.stringify(data));
  else child.stdin.write(JSON.stringify(data) + "\n");
  for (let i = 0; i < 60 && !failed && child.exitCode === null; i++) {
    await sleep(60);
    const ready = await new Promise((resolve) => {
      const socket = net.connect(port, "127.0.0.1", () =>
        socket.write(Buffer.from([5, 1, 0])),
      );
      function finish(ok) {
        socket.destroy();
        resolve(ok);
      }
      socket.setTimeout(500, () => finish(false));
      socket.once("close", () => resolve(false));
      socket.on("error", () => finish(false));
      socket.once("data", (b) => finish(b[0] === 5 && b[1] === 0));
    });
    if (ready) return child;
  }
  child.kill();
  throw Error("Adapter unavailable");
}
module.exports = { external, parseLink, validate, options, startAdapter };

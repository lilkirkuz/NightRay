const YAML = require("yaml");
const { randomUUID } = require("node:crypto");
const transports = require("./transports");
const aliases = {
  socks: "socks5",
  socks5h: "socks5",
  socks5s: "socks5",
  "socks5+tls": "socks5",
  https: "http",
  http2: "naive",
  http3: "naive",
  "naive+https": "naive",
  "naive+quic": "naive",
  relay: "gost-relay",
  hy2: "hysteria2",
  wg: "wireguard",
};
const allowed =
  "brook juicity http socks5 ss ssr vmess vless trojan hysteria hysteria2 anytls tuic ssh wireguard snell gost-relay naive mieru shadowquic masque trusttunnel".split(
    " ",
  );
const decode = (s) => Buffer.from(s, "base64url").toString();
const uri = decodeURIComponent;
function check(ok) {
  if (!ok) throw Error("Invalid profile");
}
function clean(p) {
  check(
    p &&
      typeof p === "object" &&
      allowed.includes(p.type) &&
      typeof p.server === "string" &&
      p.server &&
      !/[\s/@]/.test(p.server) &&
      Number.isInteger(+p.port) &&
      p.port > 0 &&
      p.port <= 65535,
  );
  // Never pass process settings, local file references or routing overrides from a subscription.
  if (transports.external(p)) transports.validate(p);
  const keys =
    "type server port endpoint congestion pin username password uuid alterId cipher tls sni servername client-fingerprint reality-opts alpn network grpc-opts ws-opts h2-opts http-opts flow packet-encoding udp tfo obfs obfs-param protocol protocol-param auth-str auth up down obfs-password token congestion-controller ip ipv6 private-key public-key pre-shared-key mtu reserved dns version psk obfs-opts plugin plugin-opts ws mux fingerprint udp-over-tcp encryption".split(
      " ",
    );
  const out = Object.fromEntries(
    Object.entries(p).filter(([k]) => keys.includes(k)),
  );
  if (["vless", "vmess"].includes(p.type))
    check(typeof p.uuid === "string" && p.uuid.length > 0);
  if (["ss", "ssr", "trojan", "hysteria2", "anytls"].includes(p.type))
    check(typeof p.password === "string" && p.password.length > 0);
  if (p.type === "ss" || p.type === "ssr") check(p.cipher);
  if (p.type === "wireguard")
    check(p.ip && p["public-key"] && p["private-key"]);
  if (out["private-key"])
    check(p.type === "wireguard" && /^[\w+/]{43}=$/.test(out["private-key"]));
  if (out.plugin)
    check(["obfs", "v2ray-plugin", "shadow-tls"].includes(out.plugin));
  check(
    !/"(?:certificate|private-key-path|ca|path-to-key|interface-name|dialer-proxy|skip-cert-verify|client-key|__proto__)"\s*:/.test(
      JSON.stringify(out),
    ),
  );
  out.port = +p.port;
  out.name = String(p.name || p.type.toUpperCase())
    .replace(/[\r\n\u202a-\u202e]/g, "")
    .slice(0, 100);
  return out;
}
function line(raw) {
  const scheme = raw.split(":")[0].toLowerCase();
  if (scheme === "brook" || scheme === "juicity")
    return clean(transports.parseLink(raw));
  const body = raw.slice(scheme.length + 3).split(/[?#]/)[0];
  if (scheme === "ssr") {
    const [base, params] = decode(body).split("/?"),
      q = new URLSearchParams(params);
    const [, server, port, protocol, cipher, obfs, pass] = base.match(
      /^(.+):(\d+):([^:]+):([^:]+):([^:]+):(.+)$/,
    );
    return clean({
      type: "ssr",
      server,
      port,
      protocol,
      cipher,
      obfs,
      password: decode(pass),
      name: decode(q.get("remarks") || ""),
      "obfs-param": decode(q.get("obfsparam") || ""),
      "protocol-param": decode(q.get("protoparam") || ""),
    });
  }
  if (scheme === "vmess" && !body.includes("@")) {
    const value = decode(body);
    if (!value.trim().startsWith("{")) {
      const [, cipher, id, server] = value.match(/^([^:]+):([^@]+)@(.+)$/);
      const q = new URLSearchParams(raw.split("?")[1]?.split("#")[0]);
      q.set("cipher", cipher);
      q.set("host", q.get("obfsParam") || q.get("host") || "");
      if (q.get("obfs") === "websocket") q.set("type", "ws");
      return line("vmess://" + id + "@" + server + "?" + q);
    }
    const v = JSON.parse(value);
    const query = new URLSearchParams({
      type: v.net || "tcp",
      security: v.tls || "",
      host: v.host || "",
      path: v.path || "",
      sni: v.sni || v.host || "",
      serviceName: v.path || "",
      aid: v.aid || 0,
      cipher: v.scy || "auto",
    });
    return line(
      "vmess://" +
        v.id +
        "@" +
        v.add +
        ":" +
        v.port +
        "?" +
        query +
        "#" +
        encodeURIComponent(v.ps || "VMess"),
    );
  }
  if (
    ["ss", "socks", "socks5", "https", "http"].includes(scheme) &&
    !body.includes("@") &&
    !body.includes(":") &&
    !body.includes(".")
  ) {
    const data = decode(body);
    check(data.includes(":"));
    return line(
      scheme + "://" + data + raw.slice(scheme.length + 3 + body.length),
    );
  }
  const u = new URL("node" + raw.slice(scheme.length)),
    q = Object.fromEntries(u.searchParams),
    type = aliases[scheme] || scheme;
  const user = uri(u.username),
    password = uri(u.password);
  const p = {
    type,
    server: u.hostname.replace(/^\[|\]$/g, ""),
    port: u.port || { http: 80, https: 443, ssh: 22 }[scheme],
    name: uri(u.hash.slice(1)) || q.remarks,
    udp: true,
  };
  if (["http", "socks5", "ssh", "gost-relay", "naive"].includes(type)) {
    Object.assign(p, {
      username: user,
      password,
      tls: ["https", "socks5s", "socks5+tls"].includes(scheme) || q.tls === "1",
    });
    if (type === "naive")
      p.protocol = ["http3", "naive+quic"].includes(scheme) ? "quic" : "https";
  } else if (type === "ss") {
    const pair = password ? user + ":" + password : decode(user),
      i = pair.indexOf(":");
    check(i > 0);
    p.cipher = pair.slice(0, i);
    p.password = pair.slice(i + 1);
    if (q.plugin) {
      const [name, ...args] = q.plugin.split(";");
      p.plugin = name === "obfs-local" ? "obfs" : name;
      p["plugin-opts"] = Object.fromEntries(
        args.filter(Boolean).map((a) => {
          const [k, v] = a.split("=");
          return [
            k.replace(/^obfs-host$/, "host").replace(/^obfs$/, "mode"),
            v || true,
          ];
        }),
      );
    }
  } else if (type === "wireguard") {
    const [ip, ipv6] = (q.address || q.ip || "").split(",");
    Object.assign(p, {
      ip: ip.split("/")[0],
      ipv6: ipv6?.split("/")[0],
      "private-key": user,
      "public-key": q.publickey || q.publicKey || q.peer,
      "pre-shared-key": q.presharedkey,
    });
  } else if (type === "snell") {
    p.psk = user;
    p.version = +(q.version || 3);
  } else if (type === "tuic") {
    if (password) Object.assign(p, { uuid: user, password });
    else p.token = user;
  } else if (type === "hysteria") {
    Object.assign(p, {
      "auth-str": q.auth || user,
      up: q.upmbps || "10",
      down: q.downmbps || "50",
      obfs: q.obfs,
    });
  } else if (type === "vmess" || type === "vless") {
    p.uuid = user;
    p.tls = ["tls", "reality"].includes(q.security) || q.tls === "1";
    if (type === "vmess")
      Object.assign(p, { cipher: q.cipher || "auto", alterId: +(q.aid || 0) });
    if (q.flow) p.flow = q.flow;
    if (q.encryption && q.encryption !== "none") p.encryption = q.encryption;
    if (q.security === "reality" || q.pbk) {
      check(q.pbk);
      p["reality-opts"] = { "public-key": q.pbk, "short-id": q.sid || "" };
      p["client-fingerprint"] = q.fp || "chrome";
      p.tls = true;
    }
  } else {
    p.password = password ? user + ":" + password : user;
    if (q.obfs) {
      p.obfs = q.obfs;
      p["obfs-password"] = q["obfs-password"];
    }
  }
  if (q.sni || (q.peer && type !== "wireguard"))
    p[["vmess", "vless"].includes(type) ? "servername" : "sni"] =
      q.sni || q.peer;
  if (q.fp) p["client-fingerprint"] = q.fp;
  if (q.alpn) p.alpn = q.alpn.split(",");
  if (["vless", "vmess", "trojan"].includes(type)) {
    const net = q.type || q.obfs || "tcp";
    check(["tcp", "ws", "grpc", "h2", "http", "none"].includes(net));
    if (net !== "none") p.network = net;
    if (net === "ws")
      p["ws-opts"] = {
        path: q.path || "/",
        headers: q.host ? { Host: q.host } : {},
      };
    if (net === "grpc")
      p["grpc-opts"] = { "grpc-service-name": q.serviceName || q.path || "" };
    if (net === "h2")
      p["h2-opts"] = { path: q.path || "/", host: q.host ? [q.host] : [] };
    if (net === "http")
      p["http-opts"] = {
        path: [q.path || "/"],
        headers: q.host ? { Host: [q.host] } : {},
      };
  }
  return clean(p);
}
function parse(text) {
  check(text.length < 4 * 1024 * 1024);
  text = text.trim();
  if (/^[\w+/=\s-]+$/.test(text)) text = decode(text).trim();
  let rows,
    convert = line;
  if (/^\[Interface\]/im.test(text)) {
    check((text.match(/\[Peer\]/gi) || []).length === 1);
    const v = Object.fromEntries(
      [...text.matchAll(/^([a-z]+)\s*=\s*(.+)$/gim)].map((m) => [
        m[1].toLowerCase(),
        m[2].trim(),
      ]),
    );
    const u = new URL("wg://" + v.endpoint);
    rows = [
      {
        type: "wireguard",
        server: u.hostname.replace(/^\[|\]$/g, ""),
        port: u.port,
        ip: v.address.split("/")[0],
        "private-key": v.privatekey,
        "public-key": v.publickey,
        "pre-shared-key": v.presharedkey,
      },
    ];
    convert = clean;
  } else if (/^\s*proxies\s*:/m.test(text) || /^[{[]/.test(text)) {
    const data = YAML.parse(text, { maxAliasCount: 0, logLevel: "silent" });
    rows = data.proxies || [data];
    convert = clean;
  } else
    rows = text
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s && !s.startsWith("#"));
  check(Array.isArray(rows) && rows.length <= 5000);
  const nodes = [],
    skipped = [];
  for (const row of rows) {
    try {
      nodes.push(convert(row));
    } catch {
      skipped.push(
        String(row?.type || row).match(/^[a-z0-9+-]{1,18}(?=:\/\/|$)/i)?.[0] ||
          "?",
      );
    }
  }
  check(nodes.length);
  return { nodes, skipped: skipped.length };
}
async function update(source, request = fetch) {
  const { agent, filter, limit } = source;
  let url = source.url.trim();
  if (url.startsWith("sub://")) url = decode(url.slice(6).split(/[?#]/)[0]);
  check(/^https:\/\//i.test(url) && !new URL(url).username);
  const r = await request(url, {
    signal: AbortSignal.timeout(15000),
    redirect: "error",
    headers: { "User-Agent": agent || "NightRay/0.2 Clash.Meta" },
  });
  check(r.ok);
  const chunks = [];
  let size = 0;
  for await (const b of r.body) {
    size += b.length;
    check(size < 4194304);
    chunks.push(b);
  }
  const data = parse(Buffer.concat(chunks).toString());
  const quota = {};
  for (const item of (r.headers?.get("subscription-userinfo") || "").split(
    ";",
  )) {
    const m = item
      .trim()
      .match(/^(upload|download|total|expire)\s*=\s*(\d{1,15})$/i);
    if (m) quota[m[1].toLowerCase()] = Number(m[2]);
  }
  if (filter)
    data.nodes = data.nodes.filter((n) =>
      n.name.toLowerCase().includes(filter.toLowerCase()),
    );
  if (+limit > 0) data.nodes = data.nodes.slice(0, +limit);
  check(data.nodes.length);
  return {
    ...source,
    url,
    id: source.id || randomUUID(),
    ...data,
    quota,
    updated: Date.now(),
  };
}
module.exports = { parse, update, clean };

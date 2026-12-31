const YAML = require("yaml");
const { randomUUID } = require("node:crypto");
const transports = require("./transports");
const { only, Unsupported } = require("./xhttp");
function parameters(params, keys) {
  if (new Set(params.keys()).size !== params.size) throw new Unsupported();
  const values = Object.fromEntries(params);
  only(values, keys.split(" "));
  return values;
}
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
function safeOptions(value, depth = 0) {
  check(depth <= 8);
  if (typeof value === "string") {
    check(value.length <= 32768 && !/[\x00-\x1f\x7f]/.test(value));
    return;
  }
  if (
    value == null ||
    typeof value === "boolean" ||
    (typeof value === "number" && Number.isFinite(value))
  )
    return;
  check(typeof value === "object" && Object.keys(value).length <= 256);
  for (const [key, item] of Object.entries(value)) {
    check(
      !/^(?:__proto__|prototype|constructor|client-key|client-fingerprint-path|client-certificate|ca|ca-cert|ca-str|certificate|certificate-path|private-key-path|path-to-key|interface-name|dialer-proxy|skip-cert-verify|insecure|script|command|exec|file|plugin-path)$/i.test(
        key,
      ),
    );
    check(key.length <= 128 && !/[\x00-\x1f\x7f]/.test(key));
    safeOptions(item, depth + 1);
  }
}
function clean(p) {
  check(
    p &&
      typeof p === "object" &&
      allowed.includes(p.type) &&
      typeof p.server === "string" &&
      p.server &&
      p.server.length <= 253 &&
      (require("node:net").isIP(p.server) ||
        (/^[\p{L}\p{N}_.-]+$/u.test(p.server) &&
          !p.server.includes("..") &&
          !p.server.startsWith("."))) &&
      Number.isInteger(+p.port) &&
      p.port > 0 &&
      p.port <= 65535,
  );
  // Never pass process settings, local file references or routing overrides from a subscription.
  if (p.network === "xhttp") {
    if (!["vless", "vmess", "trojan"].includes(p.type) || p.flow)
      throw new Unsupported("flow");
    only(
      p,
      (
        "name type server port udp tfo network xhttp-opts tls sni servername client-fingerprint alpn reality-opts " +
        {
          vmess: "uuid cipher alterId",
          vless: "uuid encryption",
          trojan: "password",
        }[p.type]
      ).split(" "),
    );
    if (p.sni && p.servername && p.sni !== p.servername)
      throw new Unsupported("sni");
    if ("tls" in p && typeof p.tls !== "boolean") throw new Unsupported("tls");
    if (p["reality-opts"]) {
      only(p["reality-opts"], ["public-key", "short-id"]);
      if (!p["reality-opts"]["public-key"] || p.alpn)
        throw new Unsupported("reality-opts");
    }
    if (
      !p.tls &&
      !p["reality-opts"] &&
      p.type !== "trojan" &&
      (p.alpn || p["client-fingerprint"])
    )
      throw new Unsupported("tls");
    p["xhttp-opts"] = require("./xhttp").settings(
      p["xhttp-opts"] || {},
      p.server,
    );
  } else if (transports.external(p)) transports.validate(p);
  const keys =
    "type server port xhttp-opts endpoint congestion pin username password uuid alterId cipher tls sni servername client-fingerprint reality-opts alpn network grpc-opts ws-opts h2-opts http-opts flow packet-encoding udp tfo obfs obfs-param protocol protocol-param auth-str auth up down obfs-password token congestion-controller ip ipv6 private-key public-key pre-shared-key mtu reserved dns version psk obfs-opts plugin plugin-opts ws mux fingerprint udp-over-tcp encryption".split(
      " ",
    );
  only(p, [...keys, "name"]);
  if (p.network !== "xhttp" && "xhttp-opts" in p)
    throw new Unsupported("xhttp-opts");
  if (
    ["vless", "vmess", "trojan"].includes(p.type) &&
    p.network &&
    !["xhttp", "tcp", "ws", "grpc", "h2", "http"].includes(p.network)
  )
    throw new Unsupported("network");
  const out = Object.fromEntries(
    Object.entries(p).filter(([k]) => keys.includes(k)),
  );
  safeOptions(out);
  for (const [k, v] of Object.entries(out)) {
    if (v && typeof v === "object")
      check(
        k.endsWith("-opts") ||
          ["alpn", "ws", "mux", "reserved", "dns"].includes(k),
      );
  }
  if (["vless", "vmess"].includes(p.type))
    check(typeof p.uuid === "string" && p.uuid.length > 0);
  if (["ss", "ssr", "trojan", "hysteria2", "anytls"].includes(p.type))
    check(typeof p.password === "string" && p.password.length > 0);
  if (p.network === "xhttp" && p.type === "trojan") check(p.password);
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
  if (scheme === "brook" || scheme === "juicity") {
    const link = new URL(raw);
    parameters(
      link.searchParams,
      "name remarks " +
        (scheme === "brook"
          ? link.hostname + " password"
          : "sni pinned_certchain_sha256 congestion_control allow_insecure"),
    );
    return clean(transports.parseLink(raw));
  }
  const body = raw.slice(scheme.length + 3).split(/[?#]/)[0];
  if (scheme === "ssr") {
    const [base, params] = decode(body).split("/?"),
      q = new URLSearchParams(params);
    parameters(q, "remarks obfsparam protoparam");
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
      parameters(q, "tls obfs obfsParam host path sni remarks peer type");
      q.set("cipher", cipher);
      if (q.get("obfsParam")) q.set("host", q.get("obfsParam"));
      if (q.get("obfs") === "websocket") q.set("type", "ws");
      q.delete("obfsParam");
      if (q.get("obfs") === "websocket") q.delete("obfs");
      return line("vmess://" + id + "@" + server + "?" + q);
    }
    const v = JSON.parse(value);
    only(
      v,
      "v ps id add port net mode tls host path sni aid scy type fp alpn".split(
        " ",
      ),
    );
    if (v.type && v.type !== "none") throw new Unsupported("type");
    if (raw.includes("?")) throw new Unsupported();
    const query = new URLSearchParams({
      type: v.net || "tcp",
      ...(v.mode ? { mode: v.mode } : {}),
      fp: v.fp || "",
      alpn: v.alpn || "",
      security: v.tls || "",
      ...(v.host ? { host: v.host } : {}),
      ...(v.path ? { path: v.path } : {}),
      sni: v.sni || v.host || "",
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
  const fields = {
    ss: "plugin",
    wireguard: "address ip publickey publicKey peer presharedkey",
    snell: "version",
    hysteria: "auth upmbps downmbps obfs",
    hysteria2: "obfs obfs-password",
    vmess: "security tls cipher aid",
    vless: "security tls flow encryption",
    trojan: "security",
    http: "tls",
    socks5: "tls",
    ssh: "tls",
    naive: "tls",
    "gost-relay": "tls",
  };
  const stream = ["vless", "vmess", "trojan"].includes(type);
  const transport = q.type || q.obfs || "tcp";
  const xhttp = ["xhttp", "splithttp"].includes(transport);
  parameters(
    u.searchParams,
    "remarks " +
      (fields[type] || "") +
      (type === "wireguard" ? "" : " sni peer fp alpn") +
      (stream
        ? " type obfs " +
          (xhttp
            ? "host path mode extra"
            : transport === "grpc"
              ? "serviceName path"
              : ["ws", "h2", "http"].includes(transport)
                ? "host path"
                : "")
        : "") +
      (["vmess", "vless"].includes(type) ? " pbk sid" : ""),
  );
  if (u.pathname && u.pathname !== "/") throw new Unsupported("path");
  if (
    (q.security && !["tls", "none", "reality"].includes(q.security)) ||
    (type === "trojan" && q.security && q.security !== "tls") ||
    (q.sid && !q.pbk)
  )
    throw new Unsupported("security");
  if (q.tls && !["0", "1"].includes(q.tls)) throw new Unsupported("tls");
  if (q.type && q.obfs) throw new Unsupported("obfs");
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
    let net = q.type || q.obfs || "tcp";
    if (net === "splithttp") net = "xhttp";
    if (net === "xhttp") {
      const extra = q.extra ? JSON.parse(q.extra) : {};
      if (!extra || typeof extra !== "object" || Array.isArray(extra))
        throw new Unsupported("extra");
      only(extra, require("./xhttp").extras);
      p["xhttp-opts"] = {
        ...extra,
        path: q.path || "/",
        host: q.host || "",
        mode: q.mode || "auto",
      };
    }
    if (!["xhttp", "tcp", "ws", "grpc", "h2", "http", "none"].includes(net))
      throw new Unsupported("network");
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
  check(
    typeof text === "string" &&
      Buffer.byteLength(text) < 4194304 &&
      !text.includes("\0"),
  );
  text = text.trim();
  if (/^[\w+/=\s-]+$/.test(text)) text = decode(text).trim();
  check(
    !text.includes("\0") &&
      !text.includes("\ufffd") &&
      text.split(/\r?\n/).length <= 25000,
  );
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
    only(v, "address privatekey publickey presharedkey endpoint".split(" "));
    if (v.address.includes(",")) throw new Unsupported();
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
    const doc = YAML.parseDocument(text, {
      logLevel: "silent",
      uniqueKeys: true,
    });
    check(!doc.errors.length && !doc.warnings.length);
    const data = doc.toJS({ maxAliasCount: 0 });
    rows = data.proxies || [data];
    convert = clean;
  } else
    rows = text
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter((s) => s && !s.startsWith("#"));
  check(Array.isArray(rows) && rows.length <= 5000);
  const nodes = [],
    skipped = [],
    issues = [];
  for (const row of rows) {
    try {
      nodes.push(convert(row));
    } catch (error) {
      if (
        error instanceof Unsupported &&
        issues.length < 4 &&
        !issues.includes(error.message)
      )
        issues.push(error.message);
      skipped.push(
        String(row?.type || row).match(/^[a-z0-9+-]{1,18}(?=:\/\/|$)/i)?.[0] ||
          "?",
      );
    }
  }
  if (!nodes.length && issues.length)
    throw Object.assign(new Unsupported(), { message: issues.join(" · ") });
  check(nodes.length);
  return { nodes, skipped: skipped.length, issues };
}
const subscription = require("./subscription");
async function update(source, request = fetch, identify) {
  const { agent, filter, limit } = source;
  check(
    !agent ||
      (typeof agent === "string" &&
        agent.length <= 512 &&
        !/[\x00-\x1f\x7f]/.test(agent)),
  );
  check(!limit || (Number.isInteger(+limit) && +limit >= 0 && +limit <= 5000));
  check(!filter || (typeof filter === "string" && filter.length <= 512));
  const origin = subscription.address(source.url);
  const url = origin.href;
  const signal = AbortSignal.timeout(15000);
  const headers = { "User-Agent": (!source.hwid && agent) || "NightRay/0.8.0" };
  if (source.hwid === true) {
    try {
      const value = identify(origin.origin);
      if (typeof value !== "string" || !/^[a-zA-Z0-9=-]{10,64}$/.test(value))
        throw Error();
      headers["x-hwid"] = value;
    } catch {
      throw new subscription.ProviderError("device");
    }
  }
  if (source.etag && source.nodes?.length)
    headers["If-None-Match"] = source.etag;
  let target = url,
    r,
    retried = false;
  for (let hops = 0; hops < 5; hops++) {
    try {
      r = await request(target, {
        signal,
        redirect: "manual",
        credentials: "omit",
        referrerPolicy: "no-referrer",
        headers,
      });
    } catch (error) {
      if (signal.aborted || retried) throw error;
      retried = true;
      continue;
    }
    const problem = subscription.responseError(r.headers);
    if (problem) {
      await r.body?.cancel();
      throw new subscription.ProviderError(problem);
    }
    if (r.status === 304 && source.nodes?.length)
      return { ...source, updated: Date.now() };
    if ([301, 302, 303, 307, 308].includes(r.status)) {
      const next = new URL(r.headers.get("location"), target);
      await r.body?.cancel();
      if (
        !r.headers.get("location") ||
        next.origin !== origin.origin ||
        next.username ||
        next.password
      )
        throw new subscription.ProviderError("redirect");
      target = next.href;
      continue;
    }
    if ([502, 503, 504].includes(r.status) && !retried) {
      retried = true;
      await r.body?.cancel();
      continue;
    }
    break;
  }
  check(
    r?.ok &&
      r.status === 200 &&
      Number(r.headers.get("content-length") || 0) < 4194304,
  );
  const chunks = [];
  let size = 0;
  for await (const b of r.body) {
    size += b.length;
    check(size < 4194304);
    chunks.push(b);
  }
  const body = Buffer.concat(chunks).toString();
  if (headers["x-hwid"] && body.includes(headers["x-hwid"])) throw Error();
  const data = parse(body);
  if (headers["x-hwid"] && JSON.stringify(data).includes(headers["x-hwid"]))
    throw Error();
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
  if (source.exclude)
    data.nodes = data.nodes.filter(
      (n) => !n.name.toLowerCase().includes(source.exclude.toLowerCase()),
    );
  if (+limit > 0) data.nodes = data.nodes.slice(0, +limit);
  check(data.nodes.length);
  const result = {
    ...source,
    url,
    id: source.id || randomUUID(),
    ...data,
    quota,
    deviceLimit:
      r.headers.get("x-hwid-active")?.trim().toLowerCase() === "true",
    etag: source.hwid ? undefined : r.headers.get("etag") || undefined,
    updated: Date.now(),
  };
  if (
    source.nodes?.length &&
    data.skipped &&
    data.nodes.length < source.nodes.length
  ) {
    if (data.issues.length)
      throw Object.assign(new Unsupported(), {
        message: data.issues.join(" · "),
      });
    throw Error("Partial refresh");
  }
  return result;
}
module.exports = { parse, update, clean };

async function refreshGroups(
  s,
  id,
  active,
  request = fetch,
  identify,
  kind = "manual",
) {
  const groups = s.groups.filter(
    (g) =>
      g.url &&
      (!id || g.id === id) &&
      (kind === "scheduled"
        ? subscription.due(g)
        : kind === "open"
          ? !g.hwid
          : true),
  );
  let done = 0,
    failed = 0;
  const queue = [...groups];
  async function worker() {
    while (queue.length) {
      const old = queue.shift();
      try {
        if (kind === "scheduled") old.scheduled = Date.now();
        const fresh = await update(old, request, identify);
        if (old.id === s.group) {
          const before = old.nodes[s.index];
          const matches = (n) =>
            n.type === before.type &&
            n.server === before.server &&
            n.port === before.port;
          let i = fresh.nodes.findIndex(
            (n) => matches(n) && n.name === before.name,
          );
          if (i < 0 && fresh.nodes.filter(matches).length === 1)
            i = fresh.nodes.findIndex(matches);
          if (i < 0 && active) throw Error();
          s.index = Math.max(0, i);
        }
        Object.assign(old, fresh, { failed: false, reason: undefined });
        done++;
      } catch (error) {
        if (error instanceof Unsupported) old.issues = [error.message];
        old.reason =
          error instanceof subscription.ProviderError ? error.code : undefined;
        old.failed = true;
        failed++;
      }
    }
  }
  await Promise.all(Array.from({ length: Math.min(3, groups.length) }, worker));
  return { done, failed };
}
module.exports.refreshGroups = refreshGroups;

// Only construct Xray's fixed SOCKS → XHTTP graph. Never run a provider's JSON.
const modes = ["auto", "packet-up", "stream-up", "stream-one"];
// Diagnostics must never echo provider-controlled text or values.
class Unsupported extends Error {
  constructor(key) {
    const labels =
      "noSSEHeader scMaxEachPostBytes scMinPostsIntervalMs scMaxBufferedPosts flow extra headers xmux downloadSettings maxConcurrency maxConnections hKeepAlivePeriod xPaddingBytes noGRPCHeader mode path host security network type obfs tls allowInsecure insecure skip-cert-verify dialer-proxy grpc-opts ws-opts reality-opts xhttp-opts serviceName headerType fp sni alpn packet-encoding encryption".split(
        " ",
      );
    super(
      "Параметр не поддерживается или неверен · " +
        (labels.includes(key) ? key : "неизвестное поле"),
    );
  }
}
function only(obj, keys) {
  for (const key of Object.keys(obj))
    if (!keys.includes(key)) throw new Unsupported(key);
}
function range(value, max, key) {
  const match =
    ["number", "string"].includes(typeof value) &&
    String(value).match(/^(\d{1,8})(?:-(\d{1,8}))?$/);
  if (
    !match ||
    +match[1] > max ||
    (match[2] && (+match[2] > max || +match[2] < +match[1]))
  )
    throw new Unsupported(key);
  return value;
}
const extras = [
  "xPaddingBytes",
  "noGRPCHeader",
  "noSSEHeader",
  "headers",
  "xmux",
  "scMaxEachPostBytes",
  "scMinPostsIntervalMs",
  "scMaxBufferedPosts",
  "downloadSettings",
];
function download(d, up, server) {
  const invalid = () => {
    throw new Unsupported("downloadSettings");
  };
  if (
    !d ||
    typeof d !== "object" ||
    Array.isArray(d) ||
    up.mode === "stream-one"
  )
    invalid();
  only(d, [
    "network",
    "address",
    "port",
    "security",
    "tlsSettings",
    "realitySettings",
    "xhttpSettings",
  ]);
  const { address, port, network, security } = d;
  const domain = (s) =>
    typeof s === "string" &&
    s.length <= 253 &&
    /^(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z]{2,63}$/i.test(s) &&
    !/\.(local|internal|localhost|home|lan|arpa)$/i.test(s);
  const local = address === "127.0.0.1" && server === "127.0.0.1";
  if (
    network !== "xhttp" ||
    !Number.isInteger(port) ||
    port < 1 ||
    port > 65535 ||
    (!domain(address) && !require("node:net").isIP(address))
  )
    invalid();
  if (!local && require("node:net").isIP(address)) {
    const net = require("node:net"),
      block = new net.BlockList();
    for (const [ip, bits] of [
      ["0.0.0.0", 8],
      ["10.0.0.0", 8],
      ["100.64.0.0", 10],
      ["127.0.0.0", 8],
      ["169.254.0.0", 16],
      ["172.16.0.0", 12],
      ["192.168.0.0", 16],
      ["224.0.0.0", 3],
    ])
      block.addSubnet(ip, bits);
    if (
      net.isIPv6(address)
        ? !/^[23][a-f0-9]{3}:/i.test(address)
        : block.check(address)
    )
      invalid();
  }
  if (
    !d.xhttpSettings ||
    typeof d.xhttpSettings !== "object" ||
    Array.isArray(d.xhttpSettings) ||
    "downloadSettings" in d.xhttpSettings
  )
    invalid();
  const xhttpSettings = settings(d.xhttpSettings, server);
  if (xhttpSettings.path !== up.path || xhttpSettings.mode === "stream-one")
    invalid();
  const out = { network, address, port, security, xhttpSettings };
  const fingerprints = [
    "chrome",
    "firefox",
    "safari",
    "edge",
    "ios",
    "android",
  ];
  if (security === "reality") {
    const r = d.realitySettings;
    if (!r || typeof r !== "object" || "tlsSettings" in d) invalid();
    only(r, ["serverName", "fingerprint", "password", "publicKey", "shortId"]);
    const key = r.password ?? r.publicKey;
    if (
      ("password" in r && "publicKey" in r) ||
      !domain(r.serverName) ||
      typeof key !== "string" ||
      !/^[a-zA-Z0-9_-]{43}$/.test(key) ||
      Buffer.from(key, "base64url").toString("base64url") !== key ||
      !fingerprints.includes(r.fingerprint) ||
      ("shortId" in r &&
        (typeof r.shortId !== "string" ||
          !/^(?:[a-f0-9]{2}){0,8}$/i.test(r.shortId)))
    )
      invalid();
    out.realitySettings = { ...r };
  } else if ("realitySettings" in d) invalid();
  else if (security === "tls") {
    const tls = d.tlsSettings || {};
    if (typeof tls !== "object" || Array.isArray(tls)) invalid();
    only(tls, ["serverName", "alpn", "fingerprint"]);
    const serverName = tls.serverName ?? address;
    if (!domain(serverName)) invalid();
    if (
      "alpn" in tls &&
      (!Array.isArray(tls.alpn) ||
        !tls.alpn.length ||
        tls.alpn.length > 3 ||
        !tls.alpn.every((v) => ["h2", "http/1.1", "h3"].includes(v)))
    )
      invalid();
    if ("fingerprint" in tls && !fingerprints.includes(tls.fingerprint))
      invalid();
    out.tlsSettings = { ...tls, serverName };
  } else if (!local || security !== "none" || "tlsSettings" in d) invalid();
  if (!xhttpSettings.host)
    xhttpSettings.host =
      out.tlsSettings?.serverName || out.realitySettings?.serverName || address;
  return out;
}
function settings(input, server) {
  if (!input || typeof input !== "object" || Array.isArray(input))
    throw Error("Expected XHTTP options");
  only(input, ["path", "host", "mode", ...extras]);
  const { path = "/", host = "", mode = "auto" } = input;
  if (
    typeof path !== "string" ||
    !path.startsWith("/") ||
    path.startsWith("//") ||
    /[\r\n]/.test(path) ||
    typeof host !== "string" ||
    /[\s/@]/.test(host) ||
    !modes.includes(mode)
  )
    throw Error("Invalid XHTTP options");
  const result = { mode, path, host };
  if ("downloadSettings" in input)
    result.downloadSettings = download(input.downloadSettings, result, server);
  if ("noSSEHeader" in input) {
    if (typeof input.noSSEHeader !== "boolean")
      throw new Unsupported("noSSEHeader");
    result.noSSEHeader = input.noSSEHeader;
  }
  for (const [key, max] of [
    ["scMaxEachPostBytes", 16777216],
    ["scMinPostsIntervalMs", 60000],
    ["scMaxBufferedPosts", 256],
  ]) {
    if (!(key in input)) continue;
    const value = range(input[key], max, key);
    if (
      (key === "scMaxBufferedPosts" && !Number.isInteger(value)) ||
      (key !== "scMinPostsIntervalMs" &&
        Number(String(value).split("-")[0]) < 1)
    )
      throw new Unsupported(key);
    result[key] = value;
  }
  if ("noGRPCHeader" in input) {
    if (typeof input.noGRPCHeader !== "boolean")
      throw new Unsupported("noGRPCHeader");
    result.noGRPCHeader = input.noGRPCHeader;
  }
  if ("xPaddingBytes" in input)
    result.xPaddingBytes = String(
      range(input.xPaddingBytes, 16384, "xPaddingBytes"),
    );
  if ("headers" in input) {
    const h = input.headers;
    if (
      !h ||
      typeof h !== "object" ||
      Array.isArray(h) ||
      Object.keys(h).length > 12
    )
      throw new Unsupported("headers");
    const seen = new Set();
    for (const [key, value] of Object.entries(h)) {
      const k = key.toLowerCase();
      if (
        !/^(?:x-[a-z0-9-]{1,48}|accept-language)$/.test(k) ||
        /^x-(?:forwarded|real-ip|auth|api-key|hwid|original|rewrite|http-method)/.test(
          k,
        ) ||
        seen.has(k) ||
        typeof value !== "string" ||
        !/^[\x20-\x7e]{1,512}$/.test(value) ||
        value !== value.trim()
      )
        throw new Unsupported("headers");
      seen.add(k);
    }
    result.headers = { ...h };
  }
  if ("xmux" in input) {
    const x = input.xmux;
    if (
      !x ||
      typeof x !== "object" ||
      Array.isArray(x) ||
      ("maxConcurrency" in x && "maxConnections" in x)
    )
      throw new Unsupported("xmux");
    only(x, [
      "maxConcurrency",
      "maxConnections",
      "cMaxReuseTimes",
      "hMaxRequestTimes",
      "hMaxReusableSecs",
      "hKeepAlivePeriod",
    ]);
    for (const [key, value] of Object.entries(x)) {
      if (key === "hKeepAlivePeriod") {
        if (!Number.isInteger(value) || value < -1 || value > 86400)
          throw new Unsupported(key);
      } else range(value, key.startsWith("max") ? 256 : 999999, "xmux");
    }
    result.xmux = { ...x };
  }
  return result;
}
function xray(p, port, relay, downRelay) {
  if (
    !["vless", "vmess", "trojan"].includes(p.type) ||
    p.network !== "xhttp" ||
    p.flow
  )
    throw Error();
  const address = relay ? "127.0.0.1" : p.server;
  const endpoint = { address, port: relay || p.port };
  const serverName = p.servername || p.sni || p.server;
  const opt = settings(p["xhttp-opts"] || {}, p.server);
  if (relay && opt.downloadSettings) {
    if (!downRelay || downRelay === relay)
      throw new Unsupported("downloadSettings");
    Object.assign(opt.downloadSettings, {
      address: "127.0.0.1",
      port: downRelay,
    });
  }
  if (!opt.host) opt.host = serverName;
  const streamSettings = {
    network: "xhttp",
    xhttpSettings: opt,
    security: "none",
  };
  const reality = p["reality-opts"];
  if (reality) {
    if (typeof reality["public-key"] !== "string" || !reality["public-key"])
      throw Error();
    Object.assign(streamSettings, {
      security: "reality",
      realitySettings: {
        serverName,
        fingerprint: p["client-fingerprint"] || "chrome",
        publicKey: reality["public-key"],
        shortId: reality["short-id"] || "",
      },
    });
  } else if (p.tls || p.type === "trojan") {
    Object.assign(streamSettings, {
      security: "tls",
      tlsSettings: {
        serverName,
        alpn: p.alpn,
        fingerprint: p["client-fingerprint"],
      },
    });
  }
  const user =
    p.type === "vless"
      ? { id: p.uuid, encryption: p.encryption || "none" }
      : { id: p.uuid, security: p.cipher || "auto", alterId: p.alterId || 0 };
  const settingsOut =
    p.type === "trojan"
      ? { ...endpoint, password: p.password }
      : { ...endpoint, ...user };
  return {
    log: { loglevel: "none" },
    inbounds: [
      {
        listen: "127.0.0.1",
        port,
        protocol: "socks",
        settings: { udp: true, auth: "noauth" },
      },
    ],
    outbounds: [{ protocol: p.type, settings: settingsOut, streamSettings }],
  };
}
module.exports = { extras, xray, settings, Unsupported, only };

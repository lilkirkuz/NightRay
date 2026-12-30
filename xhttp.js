// Only construct Xray's fixed SOCKS → XHTTP graph. Never run a provider's JSON.
const modes = ["auto", "packet-up", "stream-up", "stream-one"];
// Diagnostics must never echo provider-controlled text or values.
class Unsupported extends Error {
  constructor(key) {
    const labels =
      "flow extra headers xmux downloadSettings maxConcurrency maxConnections hKeepAlivePeriod xPaddingBytes noGRPCHeader mode path host security network type obfs tls allowInsecure insecure skip-cert-verify dialer-proxy grpc-opts ws-opts reality-opts xhttp-opts serviceName headerType fp sni alpn packet-encoding encryption".split(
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
    String(value).match(/^(\d{1,6})(?:-(\d{1,6}))?$/);
  if (
    !match ||
    +match[1] > max ||
    (match[2] && (+match[2] > max || +match[2] < +match[1]))
  )
    throw new Unsupported(key);
  return value;
}
function settings(input) {
  if (!input || typeof input !== "object" || Array.isArray(input))
    throw Error("Expected XHTTP options");
  only(input, [
    "path",
    "host",
    "mode",
    "xPaddingBytes",
    "noGRPCHeader",
    "headers",
    "xmux",
  ]);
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
function xray(p, port, relay) {
  if (
    !["vless", "vmess", "trojan"].includes(p.type) ||
    p.network !== "xhttp" ||
    p.flow
  )
    throw Error();
  const address = relay ? "127.0.0.1" : p.server;
  const endpoint = { address, port: relay || p.port };
  const serverName = p.servername || p.sni || p.server;
  const opt = settings(p["xhttp-opts"] || {});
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
module.exports = { xray, settings, Unsupported, only };

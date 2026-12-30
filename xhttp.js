// Only construct Xray's fixed SOCKS → XHTTP graph. Never run a provider's JSON.
const modes = ["auto", "packet-up", "stream-up", "stream-one"];
function settings(input) {
  if (!input || typeof input !== "object" || Array.isArray(input))
    throw Error("Expected XHTTP options");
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
  if (input.noGRPCHeader === true) result.noGRPCHeader = true;
  if (input.xPaddingBytes != null) {
    const m = String(input.xPaddingBytes).match(/^(\d{1,5})(?:-(\d{1,5}))?$/);
    if (!m || Number(m[1]) > 16384 || Number(m[2] || m[1]) > 16384)
      throw Error();
    result.xPaddingBytes = String(input.xPaddingBytes);
  }
  if (input.downloadSettings || input.headers || input.xmux)
    throw Error("Unsupported XHTTP options");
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
module.exports = { xray, settings };

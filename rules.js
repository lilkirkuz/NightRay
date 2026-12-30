const { domainToASCII } = require("node:url");
function parseRules(text) {
  if (
    typeof text !== "string" ||
    Buffer.byteLength(text) > 4194304 ||
    /[\x00\ufffd]/.test(text)
  )
    throw Error();
  const list = [];
  let skipped = 0,
    section = "",
    other;
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/\s*[#;].*$/, "").trim();
    if (!line || line.startsWith("//")) continue;
    if (line.startsWith("[")) {
      section = line.toLowerCase();
      continue;
    }
    if (section && section !== "[rule]") continue;
    if (line.length > 1024 || line.split(",").length > 4) {
      skipped++;
      continue;
    }
    const [kind, key, action, flag] = line
      .split(",")
      .map((x) => x.trim().toUpperCase());
    if (
      (flag &&
        (!["IP-CIDR", "IP-CIDR6"].includes(kind) || flag !== "NO-RESOLVE")) ||
      (kind === "FINAL" && action)
    ) {
      skipped++;
      continue;
    }
    if (kind === "FINAL" && ["PROXY", "DIRECT"].includes(key)) {
      other = key === "PROXY";
      continue;
    }
    if (
      ["IP-CIDR", "IP-CIDR6"].includes(kind) &&
      ["PROXY", "DIRECT", "REJECT"].includes(action)
    ) {
      const parts = key.split("/"),
        v = require("node:net").isIP(parts[0]);
      if (
        parts.length !== 2 ||
        v !== (kind === "IP-CIDR" ? 4 : 6) ||
        !/^\d{1,3}$/.test(parts[1]) ||
        Number(parts[1]) > (v === 4 ? 32 : 128)
      ) {
        skipped++;
        continue;
      }
      list.push([
        kind,
        parts[0].toLowerCase() + "/" + Number(parts[1]),
        action === "PROXY" ? "NightRay" : action,
        ...(flag === "NO-RESOLVE" ? ["no-resolve"] : []),
      ]);
      continue;
    }
    if (
      !["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD"].includes(kind) ||
      !["PROXY", "DIRECT", "REJECT"].includes(action) ||
      !key
    ) {
      skipped++;
      continue;
    }
    const domain = domainToASCII(key.toLowerCase());
    if (
      !/^[a-z0-9.-]+$/.test(domain) ||
      domain.includes("..") ||
      domain.startsWith(".") ||
      domain.endsWith(".")
    ) {
      skipped++;
      continue;
    }
    list.push([kind, domain, action === "PROXY" ? "NightRay" : action]);
  }
  if (!list.length || list.length > 10000) throw Error("No valid domain rules");
  return { list, skipped, other };
}
function serialize(rows) {
  return rows
    .map(([type, destination, via, flag]) =>
      [type, destination, via === "NightRay" ? "PROXY" : via, flag]
        .filter(Boolean)
        .join(","),
    )
    .join("\n");
}
function moduleFrom(text, name = "Модуль") {
  const title = text.match(/^#!name\s*=\s*(.{1,80})/im)?.[1];
  const parsed = parseRules(text);
  return {
    id: require("node:crypto").randomUUID(),
    name: title?.replace(/[\x00-\x1f\u202a-\u202e\u2066-\u2069]/g, "") || name,
    enabled: true,
    list: parsed.list,
  };
}
function ordered(state) {
  return [
    ...(state.modules || []).filter((m) => m.enabled).flatMap((m) => m.list),
    ...(state.imported || []),
  ];
}
module.exports = { parseRules, serialize, moduleFrom, ordered };

// A user-entered address is fetched once. Never follow links embedded in modules.
async function fromURL(input, request = fetch) {
  const url = new URL(input);
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.href.length > 4096
  )
    throw Error();
  const res = await request(url, {
    redirect: "error",
    credentials: "omit",
    signal: AbortSignal.timeout(12000),
  });
  const max = 4 * 1024 * 1024;
  if (res.status !== 200 || +res.headers.get("content-length") > max)
    throw Error();
  const chunks = [];
  let size = 0;
  for await (const b of res.body) {
    size += b.length;
    if (size > max) throw Error();
    chunks.push(b);
  }
  const parsed = parseRules(Buffer.concat(chunks).toString());
  return {
    id: require("node:crypto").randomUUID(),
    name: "HTTPS",
    enabled: false,
    list: parsed.list,
    skipped: parsed.skipped,
  };
}
module.exports.fromURL = fromURL;

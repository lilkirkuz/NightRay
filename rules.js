const { domainToASCII } = require("node:url");
function parseRules(text) {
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
    const [kind, key, action, flag] = line
      .split(",")
      .map((x) => x.trim().toUpperCase());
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
module.exports = { parseRules };

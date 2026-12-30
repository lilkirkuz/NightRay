// Portable files are deliberately independent of the device-specific safeStorage key.
const crypto = require("node:crypto"),
  { promisify } = require("node:util"),
  { clean } = require("./profiles");
const { parseRules, serialize } = require("./rules");
const derive = promisify(crypto.scrypt);
const header = Buffer.from("NightRay01");
function check(ok) {
  if (!ok) throw Error("Invalid backup");
}
async function key(password, salt) {
  check(
    typeof password === "string" &&
      password.length >= 12 &&
      password.length <= 1024,
  );
  return derive(password, salt, 32, {
    N: 65536,
    r: 8,
    p: 1,
    maxmem: 128 * 1024 * 1024,
  });
}
async function seal(state, password) {
  const salt = crypto.randomBytes(16),
    iv = crypto.randomBytes(12);
  const secret = await key(password, salt);
  try {
    const cipher = crypto.createCipheriv("aes-256-gcm", secret, iv);
    cipher.setAAD(header);
    const bytes = cipher.update(JSON.stringify(state), "utf8");
    check(bytes.length <= 16 * 1024 * 1024);
    return Buffer.concat([
      header,
      salt,
      iv,
      bytes,
      cipher.final(),
      cipher.getAuthTag(),
    ]);
  } finally {
    secret.fill(0);
  }
}
function validateRules(rows) {
  if (!rows?.length) return [];
  check(Array.isArray(rows) && rows.length <= 10000);
  const text = serialize(rows);
  const parsed = parseRules(text);
  check(parsed.list.length === rows.length && !parsed.skipped);
  return parsed.list;
}
function validate(data) {
  check(Array.isArray(data.groups) && data.groups.length <= 1000);
  const groups = data.groups.map((g) => {
    check(
      typeof g.name === "string" &&
        Array.isArray(g.nodes) &&
        g.nodes.length &&
        g.nodes.length <= 5000,
    );
    const result = {
      id: crypto.randomUUID(),
      name: g.name.slice(0, 128),
      nodes: g.nodes.map(clean),
    };
    if (g.url) {
      const url = new URL(g.url);
      check(url.protocol === "https:" && !url.username && !url.password);
      result.url = url.href;
      for (const k of ["filter", "agent", "limit"])
        if (typeof g[k] === "string") result[k] = g[k].slice(0, 512);
    }
    for (const k of ["udp", "tfo"])
      if (typeof g[k] === "boolean") result[k] = g[k];
    return result;
  });
  const selected =
    groups[data.groups.findIndex((g) => g.id === data.group)] || groups[0];
  const index =
    Number.isInteger(data.index) && selected?.nodes[data.index]
      ? data.index
      : 0;
  const custom = {},
    enabled = {};
  for (const d of Object.keys(data.custom || {})) {
    check(
      /^[a-z0-9][a-z0-9.-]{0,252}$/.test(d) &&
        !d.includes("..") &&
        !Object.hasOwn(Object.prototype, d),
    );
    custom[d] = d;
  }
  for (const k of [
    ...Object.keys(require("./engine").services),
    ...Object.keys(custom),
  ])
    enabled[k] = data.enabled?.[k] === true;
  const modules = (data.modules || []).map((m) => ({
    id: crypto.randomUUID(),
    name: String(m.name).slice(0, 80),
    enabled: m.enabled === true,
    list: validateRules(m.list),
  }));
  check(modules.length <= 100);
  return {
    groups,
    group: selected?.id,
    index,
    custom,
    enabled,
    modules,
    imported: validateRules(data.imported),
    mode: ["rules", "direct", "proxy"].includes(data.mode)
      ? data.mode
      : "rules",
    other: data.other === true,
    record: false,
    ipv6: data.ipv6 !== false,
    theme: data.theme === "light" ? "light" : "dark",
    port:
      Number.isInteger(data.port) && data.port >= 1024 && data.port <= 65535
        ? data.port
        : 17890,
  };
}
async function open(bytes, password, decode = validate) {
  check(
    bytes.length >= 55 &&
      bytes.length <= 16 * 1024 * 1024 + 54 &&
      bytes.subarray(0, 10).equals(header),
  );
  const secret = await key(password, bytes.subarray(10, 26));
  try {
    const cipher = crypto.createDecipheriv(
      "aes-256-gcm",
      secret,
      bytes.subarray(26, 38),
    );
    cipher.setAAD(header);
    cipher.setAuthTag(bytes.subarray(-16));
    return decode(
      JSON.parse(
        Buffer.concat([
          cipher.update(bytes.subarray(38, -16)),
          cipher.final(),
        ]).toString(),
      ),
    );
  } finally {
    secret.fill(0);
  }
}
// Do not include local history, sync metadata, automatic actions or provider headers.
function forExport(state, links = false) {
  const data = validate(state);
  const selected = data.groups.findIndex((g) => g.id === data.group);
  data.groups.forEach((g, i) => {
    g.id = "group-" + i;
    delete g.agent;
    if (!links) {
      delete g.url;
      delete g.filter;
      delete g.limit;
    }
  });
  data.group = data.groups[selected]?.id;
  return data;
}
module.exports = { seal, open, validate, forExport };

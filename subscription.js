// Installation-local random aliases. No identifiers from hardware or provider input.
const fs = require("node:fs"),
  path = require("node:path"),
  { randomUUID } = require("node:crypto");
function address(raw) {
  if (typeof raw !== "string" || raw.length > 16384) throw Error();
  let url = raw.trim();
  if (url.startsWith("sub://"))
    url = Buffer.from(url.slice(6).split(/[?#]/)[0], "base64url")
      .toString()
      .trim();
  if (!/^https:\/\//i.test(url) || /[\x00-\x20\\]/.test(url)) throw Error();
  const parsed = new URL(url);
  if (parsed.username || parsed.password || !parsed.hostname) throw Error();
  return parsed;
}
function vault(dir, codec) {
  const file = path.join(dir, "device.bin");
  return (origin) => {
    if (address(origin).origin !== origin || !codec.isEncryptionAvailable())
      throw Error();
    const entries = fs.existsSync(file)
      ? JSON.parse(codec.decryptString(fs.readFileSync(file)))
      : {};
    if (!entries || typeof entries !== "object" || Array.isArray(entries))
      throw Error();
    if (!Object.hasOwn(entries, origin)) {
      entries[origin] = randomUUID();
      const tmp = file + "." + randomUUID();
      fs.writeFileSync(tmp, codec.encryptString(JSON.stringify(entries)), {
        mode: 0o600,
        flag: "wx",
        flush: true,
      });
      fs.renameSync(tmp, file);
    }
    const value = entries[origin];
    if (
      typeof value !== "string" ||
      !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(
        value,
      )
    )
      throw Error();
    return value;
  };
}
const reasons = {
  required:
    "Провайдер требует HWID. Включите его для этой подписки, если согласны.",
  limit: "Достигнут лимит устройств. Обратитесь к провайдеру.",
  redirect:
    "Переход на другой адрес запрещён. Уточните прямой HTTPS-адрес у провайдера.",
  device: "Локальный HWID недоступен. Проверьте системное хранилище ключей.",
};
class ProviderError extends Error {
  constructor(code) {
    super(reasons[code]);
    this.code = code;
  }
}
function responseError(headers) {
  const yes = (k) => headers.get(k)?.trim().toLowerCase() === "true";
  if (yes("x-hwid-max-devices-reached") || yes("x-hwid-limit")) return "limit";
  if (yes("x-hwid-not-supported")) return "required";
}
function options(input) {
  const interval = Number(input.interval || 0);
  if (!Number.isInteger(interval) || interval < 0 || interval > 24)
    throw Error();
  const limit = String(input.limit ?? "").trim();
  if (limit !== "" && (!/^\d{1,4}$/.test(limit) || Number(limit) > 5000))
    throw Error();
  const exclude = String(input.exclude || "").trim(),
    filter = String(input.filter || "").trim();
  if (exclude.length > 512 || filter.length > 512) throw Error();
  return {
    interval,
    limit,
    hidden: limit !== "" && Number(limit) === 0,
    hwid: input.hwid === true,
    exclude,
    filter,
  };
}
function due(g, now = Date.now()) {
  return (
    !!g.url &&
    Number.isInteger(g.interval) &&
    g.interval >= 1 &&
    g.interval <= 24 &&
    !["limit", "required", "redirect", "device"].includes(g.reason) &&
    now - Math.max(g.updated || 0, g.scheduled || 0) >= g.interval * 3600000
  );
}
module.exports = {
  address,
  vault,
  responseError,
  ProviderError,
  reasons,
  options,
  due,
};

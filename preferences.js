// Append-only shared directory. No background transfer or stored folder/password.
const fs = require("node:fs"),
  path = require("node:path"),
  crypto = require("node:crypto");
const { services } = require("./engine"),
  portable = require("./portable");
const fields = [...Object.keys(services), "theme"];
const prefix = "NightRay-settings-";
function check(ok) {
  if (!ok) throw Error("Invalid settings history");
}
function prefs(s) {
  const data = Object.fromEntries(
    Object.keys(services).map((k) => [k, s.enabled[k] === true]),
  );
  data.theme = s.theme === "light" ? "light" : "dark";
  return data;
}
function validate(doc) {
  check(
    doc.format === 1 &&
      typeof doc.store === "string" &&
      /^[a-f0-9-]{36}$/.test(doc.store),
  );
  check(Number.isSafeInteger(doc.rev) && doc.rev > 0 && doc.rev <= 999999);
  check(Object.keys(doc.values).length === fields.length);
  for (const k of fields)
    check(
      k === "theme"
        ? ["light", "dark"].includes(doc.values[k])
        : typeof doc.values[k] === "boolean",
    );
  return doc;
}
const filename = (n) => prefix + String(n).padStart(6, "0") + ".nrs";
const hash = (b) => crypto.createHash("sha256").update(b).digest("hex");
function read(dir) {
  check(fs.lstatSync(dir).isDirectory());
  const files = fs
    .readdirSync(dir)
    .filter((n) => n.toLowerCase().startsWith(prefix.toLowerCase()))
    .sort();
  for (let i = 0; i < files.length; i++) check(files[i] === filename(i + 1));
  function at(n) {
    if (!n) return null;
    const name = path.join(dir, filename(n)),
      stat = fs.lstatSync(name);
    check(stat.isFile() && stat.size <= 8192);
    return fs.readFileSync(name);
  }
  const rev = files.length,
    bytes = at(rev);
  return { rev, bytes, digest: bytes ? hash(bytes) : null, at };
}
function merge(local, remote, base) {
  const values = { ...local },
    conflicts = [];
  for (const k of fields) {
    if (local[k] === remote[k]) continue;
    if (base && local[k] === base[k]) values[k] = remote[k];
    else if (!base || remote[k] !== base[k]) conflicts.push(k);
  }
  return { values, conflicts };
}
async function plan(dir, password, state) {
  const head = read(dir),
    local = prefs(state);
  const previous = state.syncBase;
  let doc;
  if (head.bytes) {
    doc = await portable.open(head.bytes, password, validate);
    check(
      doc.rev === head.rev &&
        doc.parent === (head.rev === 1 ? null : hash(head.at(head.rev - 1))),
    );
    if (previous?.store === doc.store) {
      check(
        previous.rev <= head.rev &&
          hash(head.at(previous.rev)) === previous.digest,
      );
    }
  }
  const base = doc && previous?.store === doc.store ? previous.values : null;
  const remote = doc?.values || local;
  const { values, conflicts } = merge(local, remote, base);
  return {
    head,
    local,
    remote,
    store: doc?.store || crypto.randomUUID(),
    values,
    conflicts,
  };
}
async function apply(dir, password, plan, state, choice) {
  check(["local", "remote"].includes(choice));
  const { head, store, conflicts, remote, local } = plan;
  const values = { ...plan.values };
  for (const k of conflicts) values[k] = plan[choice][k];
  check(fields.every((k) => prefs(state)[k] === local[k]));
  const push = !head.rev || fields.some((k) => values[k] !== remote[k]);
  const rev = head.rev + Number(push);
  const data = push
    ? await portable.seal(
        validate({ format: 1, store, rev, parent: head.digest, values }),
        password,
      )
    : head.bytes;
  const latest = read(dir);
  check(latest.rev === head.rev && latest.digest === head.digest);
  if (push)
    fs.writeFileSync(path.join(dir, filename(rev)), data, {
      flag: "wx",
      mode: 0o600,
      flush: true,
    });
  const next = structuredClone(state);
  for (const k of Object.keys(services)) next.enabled[k] = values[k];
  next.theme = values.theme;
  next.syncBase = { store, rev, digest: hash(data), values };
  return next;
}
module.exports = { plan, apply, prefs, merge };

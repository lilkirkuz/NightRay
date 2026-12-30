const test = require("node:test"),
  assert = require("node:assert/strict");
const fs = require("node:fs"),
  path = require("node:path"),
  os = require("node:os");
const { plan, apply, prefs } = require("../preferences");
const { evaluate } = require("../scenario");
const { open } = require("../portable");
const password = "fixture only sample";
const temp = () => fs.mkdtempSync(path.join(os.tmpdir(), "nr-sync-"));
const initial = () => ({
  enabled: { YouTube: true, "example.invalid": true },
  theme: "dark",
  groups: [{ url: "https://example.invalid/synthetic" }],
});
test("limited scenario language has no code path for scripts or custom names", () => {
  const s = initial();
  assert.deepEqual(
    evaluate(
      'SET "YouTube" OFF\nIF "YouTube" OFF THEN SET "Telegram" ON',
      s.enabled,
    ),
    [
      ["YouTube", false],
      ["Telegram", true],
    ],
  );
  assert.equal(s.enabled.YouTube, true);
  for (const line of [
    'import "os"',
    "while true do end",
    'SET "constructor" ON',
    'SET "example.invalid" OFF',
    'SET "YouTube" ON; unknown',
    "#".repeat(4097),
    "#\n".repeat(65),
  ])
    assert.throws(() => evaluate(line, s.enabled));
});
test("two devices, conflict, private fields, three-way merge and stale writer", async () => {
  const dir = temp();
  const push = async (s, choice = "local") =>
    apply(dir, password, await plan(dir, password, s), s, choice);
  let a = await push(initial());
  const raw = fs.readFileSync(path.join(dir, fs.readdirSync(dir)[0]));
  const stored = await open(raw, password, (x) => x);
  assert.deepEqual(stored.values, prefs(a));
  assert.ok(!JSON.stringify(stored).includes("example.invalid"));
  assert.ok(!raw.includes("YouTube"));
  await assert.rejects(plan(dir, "wrong sample phrase", a));
  const other = initial();
  other.enabled.YouTube = false;
  const first = await plan(dir, password, other);
  assert.deepEqual(first.conflicts, ["YouTube"]);
  let b = await apply(dir, password, first, other, "remote");
  assert.equal(b.enabled.YouTube, true);
  assert.equal(b.enabled["example.invalid"], true);
  b.theme = "light";
  const stale = await plan(dir, password, b);
  a.enabled.Discord = true;
  a = await push(a);
  await assert.rejects(apply(dir, password, stale, b, "local"));
  b = await push(b);
  assert.equal(b.enabled.Discord, true);
  a = await push(a);
  assert.equal(a.theme, "light");
  assert.equal(fs.readdirSync(dir).length, 3);
  const old = temp();
  for (const f of fs.readdirSync(dir).slice(0, 2))
    fs.copyFileSync(path.join(dir, f), path.join(old, f));
  await assert.rejects(plan(old, password, a));
  const bad = path.join(dir, fs.readdirSync(dir).at(-1));
  const damaged = fs.readFileSync(bad);
  damaged[48] ^= 1;
  fs.writeFileSync(bad, damaged);
  await assert.rejects(plan(dir, password, b));
});
test("parallel first writes never replace a version and conflict copies fail closed", async () => {
  const dir = temp(),
    a = initial();
  const p = await plan(dir, password, a);
  const results = await Promise.allSettled([
    apply(dir, password, p, a, "local"),
    apply(dir, password, p, a, "remote"),
  ]);
  assert.equal(results.filter((x) => x.status === "fulfilled").length, 1);
  fs.writeFileSync(
    path.join(dir, "NightRay-settings-000001 conflict.nrs"),
    "fixture",
  );
  await assert.rejects(plan(dir, password, a));
});
test("manual HTTPS rule import starts disabled and never executes provider scripts", async () => {
  const { fromURL } = require("../rules");
  const url = "https://example.invalid/module";
  const result = await fromURL(url, async (_, o) => {
    assert.equal(o.redirect, "error");
    assert.equal(o.credentials, "omit");
    return new Response(
      '[Rule]\nDOMAIN,example.org,REJECT\n[Script]\nSET "YouTube" ON',
    );
  });
  assert.equal(result.enabled, false);
  assert.deepEqual(result.list, [["DOMAIN", "example.org", "REJECT"]]);
  assert.ok(!JSON.stringify(result).includes(url));
  await assert.rejects(fromURL("http://example.invalid/", () => assert.fail()));
  await assert.rejects(
    fromURL(url, async () => new Response(null, { status: 302 })),
  );
  await assert.rejects(
    fromURL(url, async () => new Response("x".repeat(4194305))),
  );
});

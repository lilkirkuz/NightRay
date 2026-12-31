// Static checks never execute any extracted application or network helper.
const assert = require("node:assert/strict"),
  path = require("node:path"),
  fs = require("node:fs"),
  crypto = require("node:crypto");
const Zip = require("adm-zip");
const sha = (b) => crypto.createHash("sha256").update(b).digest("hex");
const version = require("../package.json").version;
const root = path.resolve(process.argv[2] || "dist/" + version);
const sums = fs
  .readFileSync(path.join(root, "SHA256SUMS.txt"), "utf8")
  .trim()
  .split(/\r?\n/);
assert.equal(sums.length, 6);
for (const name of [
  "NightRay-darwin-arm64.pkg",
  "NightRay-darwin-x64.pkg",
  "NightRay-win32-x64.msi",
]) {
  const bytes = fs.readFileSync(path.join(root, name));
  assert.ok(sums.includes(sha(bytes) + "  " + name));
  assert.equal(
    bytes.subarray(0, 4).toString("hex"),
    name.endsWith(".pkg") ? "78617221" : "d0cf11e0",
  );
  console.log(name, "SHA256 + format OK");
}
for (const target of ["darwin-arm64", "darwin-x64", "win32-x64"]) {
  const name = "NightRay-" + target + ".zip";
  const bytes = fs.readFileSync(path.join(root, name));
  assert.ok(sums.includes(sha(bytes) + "  " + name));
  const win = target.startsWith("win"),
    zip = new Zip(bytes);
  const base = win ? "NightRay-" + target + "/" : "NightRay.app/Contents/";
  const resources = base + (win ? "resources/" : "Resources/");
  const paths = new Set();
  for (const e of zip.getEntries()) {
    const n = e.entryName;
    assert.ok(
      !paths.has(n) &&
        !n.includes("\\") &&
        !n.startsWith("/") &&
        !/(^|\/)(\.\.|\.git|\.env|\.DS_Store|__MACOSX|profiles\.bin|previous\.bin|restore\.bin|[^/]*\.(nray|nrs))($|\/)/i.test(
          n,
        ),
      n,
    );
    paths.add(n);
  }
  const read = (n) => {
    const e = zip.getEntry(n);
    assert.ok(e, n);
    return e.getData();
  };
  for (const doc of [
    "README.md",
    "RUNBOOK.md",
    "COMPATIBILITY.md",
    "LICENSE",
    "Xray-LICENSE.txt",
    "AGPL-3.0.txt",
    ...(win ? ["Wintun-LICENSE.txt"] : []),
  ])
    assert.equal(
      sha(read(resources + doc)),
      sha(fs.readFileSync(doc.endsWith(".txt") ? "native/" + doc : doc)),
    );
  const asar = read(resources + "app.asar");
  for (const file of [
    "main.js",
    "ui.js",
    "preferences.js",
    "scenario.js",
    "engine.js",
    "health.js",
    "updates.js",
    "path-test.js",
    "subscription.js",
    "logo.png",
    "style.css",
    "portable.js",
    "rules.js",
    "profiles.js",
    "xhttp.js",
    "tunnel.js",
    "transports.js",
    "system.js",
    "preload.js",
    "index.html",
  ])
    assert.ok(asar.includes(fs.readFileSync(file)), file);
  const binaries = [
    base + (win ? "NightRay.exe" : "MacOS/NightRay"),
    ...["mihomo", "nr-tunnel", "nr-juicity", "nr-brook", "nr-xray"].map(
      (f) => resources + f + (win ? ".exe" : ""),
    ),
  ];
  for (const file of binaries) {
    const b = read(file);
    if (win) {
      assert.equal(b.toString("ascii", 0, 2), "MZ");
      const pe = b.readUInt32LE(60);
      assert.equal(b.readUInt32LE(pe), 0x4550);
      assert.equal(b.readUInt16LE(pe + 4), 0x8664);
    } else {
      assert.equal(b.readUInt32LE(0), 0xfeedfacf);
      assert.equal(
        b.readUInt32LE(4),
        target.endsWith("arm64") ? 0x100000c : 0x1000007,
      );
    }
  }
  console.log(name, "SHA256 + architecture + sources + licenses OK");
}

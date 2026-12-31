const test = require("node:test"),
  assert = require("node:assert/strict"),
  fs = require("node:fs"),
  path = require("node:path"),
  os = require("node:os"),
  { createHash } = require("node:crypto");
const { select, check, download } = require("../updates");
const release = (version, target = "darwin-arm64") => {
  const name =
    "NightRay-" + target + (target.startsWith("win") ? ".msi" : ".pkg");
  return {
    draft: false,
    prerelease: true,
    tag_name: "v" + version,
    assets: [
      {
        name,
        state: "uploaded",
        browser_download_url:
          "https://github.com/lilkirkuz/NightRay/releases/download/v" +
          version +
          "/" +
          name,
        digest: "sha256:" + createHash("sha256").update("demo").digest("hex"),
        size: 4,
      },
    ],
  };
};
test("public metadata, numeric versions, prereleases, platform selection, no rollback", async () => {
  for (const t of ["darwin-arm64", "darwin-x64", "win32-x64"]) {
    const list = [
      release("0.9.9", t),
      { ...release("1.0.0", t), draft: true },
      release("0.10.0", t),
    ];
    const next = await check("0.9.9", t, async (url, o) => {
      assert.equal(
        url,
        "https://api.github.com/repos/lilkirkuz/NightRay/releases?per_page=20",
      );
      assert.equal(o.redirect, "error");
      assert.equal(o.credentials, "omit");
      assert.deepEqual(Object.keys(o.headers), ["User-Agent", "Accept"]);
      return Response.json(list);
    });
    assert.equal(next.version, "0.10.0");
    assert.equal(select(list, "1.0.0", t), null);
    assert.equal(select(list, next.version, t), null);
  }
  for (const change of [
    { size: -1 },
    { browser_download_url: "https://example.invalid" },
    { digest: null },
    { name: "../example" },
  ]) {
    const r = release("1.0.0");
    Object.assign(r.assets[0], change);
    assert.throws(() => select([r], "0.8.0", "darwin-arm64"));
  }
});
test("never expose a corrupt installer, reject redirects off GitHub, preserve existing files", async (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nr-release-"));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const a = select([release("1.0.0")], "0.8.0", "darwin-arm64");
  for (const body of ["fail", "too long", ""])
    await assert.rejects(download(a, dir, async () => new Response(body)));
  for (const url of [
    "https://127.0.0.1/",
    "http://release-assets.githubusercontent.com/",
    "https://release-assets.githubusercontent.com.example.org/",
  ]) {
    let count = 0;
    await assert.rejects(
      download(a, dir, async () => {
        count++;
        return Response.redirect(url);
      }),
    );
    assert.equal(count, 1);
  }
  assert.deepEqual(fs.readdirSync(dir), []);
  const first = await download(a, dir, async (url) =>
    url === a.url
      ? Response.redirect("https://release-assets.githubusercontent.com/test")
      : new Response("demo"),
  );
  const second = await download(a, dir, async () => new Response("demo"));
  assert.notEqual(first, second);
  assert.equal(fs.readFileSync(first, "utf8"), "demo");
});

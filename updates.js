// Public metadata only. The renderer never chooses the repository, URL or file name.
const fs = require("node:fs/promises"),
  path = require("node:path"),
  { createHash } = require("node:crypto");
const repo = "lilkirkuz/NightRay",
  api = "https://api.github.com/repos/" + repo + "/releases?per_page=20";
const headers = {
  "User-Agent": "NightRay",
  Accept: "application/vnd.github+json",
};
const semver = /^(0|[1-9]\d{0,6})\.(0|[1-9]\d{0,6})\.(0|[1-9]\d{0,6})$/;
function compare(a, b) {
  const parts = b.split(".");
  return a.split(".").reduce((r, n, i) => r || Number(n) - Number(parts[i]), 0);
}
function select(releases, current, target) {
  if (
    !semver.test(current) ||
    !Array.isArray(releases) ||
    !["win32-x64", "darwin-x64", "darwin-arm64"].includes(target)
  )
    throw Error();
  const candidates = releases
    .filter(
      (r) =>
        r?.draft === false &&
        typeof r.tag_name === "string" &&
        r.tag_name.startsWith("v") &&
        semver.test(r.tag_name.slice(1)),
    )
    .sort((a, b) => compare(b.tag_name.slice(1), a.tag_name.slice(1)));
  const latest = candidates[0];
  if (!latest) throw Error();
  const version = latest.tag_name.slice(1);
  if (compare(version, current) <= 0) return null;
  const name =
    "NightRay-" + target + (target.startsWith("win") ? ".msi" : ".pkg");
  const asset = latest.assets.find((a) => a.name === name);
  const url =
    "https://github.com/" +
    repo +
    "/releases/download/v" +
    version +
    "/" +
    name;
  if (
    !asset ||
    asset.state !== "uploaded" ||
    asset.browser_download_url !== url ||
    !Number.isSafeInteger(asset.size) ||
    asset.size <= 0 ||
    asset.size > 536870912 ||
    !/^sha256:[a-f0-9]{64}$/.test(asset.digest)
  )
    throw Error();
  return {
    version,
    name,
    url,
    size: asset.size,
    digest: asset.digest,
    preview: latest.prerelease === true,
  };
}
async function check(current, target, request = fetch) {
  const response = await request(api, {
    headers,
    credentials: "omit",
    redirect: "error",
    signal: AbortSignal.timeout(10000),
  });
  if (response.status !== 200) throw Error();
  const chunks = [];
  let total = 0;
  for await (const chunk of response.body) {
    if ((total += chunk.length) > 4194304) throw Error();
    chunks.push(chunk);
  }
  return select(JSON.parse(Buffer.concat(chunks).toString()), current, target);
}
async function download(asset, dir, request = fetch) {
  const opts = {
    headers: { "User-Agent": "NightRay" },
    redirect: "manual",
    credentials: "omit",
    signal: AbortSignal.timeout(900000),
  };
  let response = await request(asset.url, opts);
  if ([301, 302, 303, 307, 308].includes(response.status)) {
    await response.body?.cancel();
    const url = new URL(response.headers.get("location"));
    if (
      url.origin !== "https://release-assets.githubusercontent.com" ||
      url.username ||
      url.password
    )
      throw Error();
    response = await request(url.href, opts);
  }
  if (response.status !== 200) throw Error();
  const folder = await fs.mkdtemp(
    path.join(dir, "NightRay-" + asset.version + "-"),
  );
  const file = path.join(folder, asset.name),
    partial = file + ".part";
  try {
    const handle = await fs.open(partial, "wx", 0o600);
    const hash = createHash("sha256");
    let bytes = 0;
    try {
      for await (const chunk of response.body) {
        bytes += chunk.byteLength;
        if (bytes > asset.size) throw Error();
        hash.update(chunk);
        await handle.writeFile(chunk);
      }
      await handle.sync();
    } finally {
      await handle.close();
    }
    if (bytes !== asset.size || "sha256:" + hash.digest("hex") !== asset.digest)
      throw Error();
    await fs.rename(partial, file);
    return file;
  } catch (error) {
    await fs.unlink(partial).catch(() => {});
    await fs.rmdir(folder).catch(() => {});
    throw error;
  }
}
function register({ app, ipcMain, shell }, win) {
  let offer,
    active = false;
  ipcMain.handle("release", async (event, action) => {
    if (event.senderFrame !== win.webContents.mainFrame || active)
      return { status: "busy" };
    active = true;
    try {
      if (action === "check") {
        offer = null;
        offer = await check(
          require("./package.json").version,
          process.platform + "-" + process.arch,
        );
        return offer
          ? {
              status: "available",
              version: offer.version,
              preview: offer.preview,
            }
          : { status: "current" };
      }
      if (action === "download" && offer) {
        const file = await download(offer, app.getPath("downloads"));
        shell.showItemInFolder(file);
        return { status: "saved", version: offer.version };
      }
      return { status: "error" };
    } catch {
      return { status: "error" };
    } finally {
      active = false;
    }
  });
}
module.exports = { select, check, download, register };

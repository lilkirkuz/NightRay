const { app, safeStorage } = require("electron");
const path = require("node:path");
if (!path.basename(app.getPath("userData")).startsWith("nightray-ui-"))
  throw Error("Requires isolated test directory");
Object.assign(safeStorage, {
  isEncryptionAvailable: () => true,
  encryptString: (s) => Buffer.from(s),
  decryptString: (b) => b.toString(),
});
require("../system").SystemProxy.prototype.enable = () => {
  throw Error("Disabled in test");
};
// Testing must never invoke an OS authorization prompt or modify real routes.
const bridge = require("../tunnel");
bridge.egress = async () => ({ name: "lo0", servers: ["192.0.2.1"] });
bridge.Tunnel = class {
  async start() {
    this.active = true;
  }
  async stop() {
    this.active = false;
  }
};
const { dialog } = require("electron");
const copy = path.join(app.getPath("userData"), "test.nray");
const mod = path.join(app.getPath("userData"), "test.sgmodule");
require("node:fs").writeFileSync(
  mod,
  "#!name=DemoRules\n[Rule]\nDOMAIN,example.org,REJECT",
);
dialog.showSaveDialog = async () => ({ filePath: copy });
dialog.showOpenDialog = async (_, opts) => ({
  filePaths: [
    opts.properties.includes("openDirectory")
      ? app.getPath("userData")
      : opts.filters
        ? copy
        : mod,
  ],
});
// No provider traffic in UI tests. Only the local core API and a synthetic response.
globalThis.subscriptionFlags = [];
globalThis.allowSubscription = false;
const releases = process.argv.includes("--release-fixture");
if (releases) {
  globalThis.releaseCalls = [];
  app.setPath("downloads", app.getPath("userData"));
  require("electron").shell.showItemInFolder = (file) => {
    if (
      file.startsWith(app.getPath("userData") + path.sep) &&
      require("node:fs").readFileSync(file, "utf8") === "demo"
    )
      globalThis.releaseCalls.push("show");
  };
}
const nativeFetch = globalThis.fetch;
globalThis.fetch = async (url, options) => {
  const u = new URL(url);
  if (releases) {
    const target = process.platform + "-" + process.arch;
    const name =
      "NightRay-" + target + (process.platform === "win32" ? ".msi" : ".pkg");
    const link =
      "https://github.com/lilkirkuz/NightRay/releases/download/v0.9.0/" + name;
    if (u.origin === "https://api.github.com") {
      globalThis.releaseCalls.push("check");
      return Response.json([
        {
          tag_name: "v0.9.0",
          draft: false,
          prerelease: true,
          assets: [
            {
              name,
              size: 4,
              state: "uploaded",
              browser_download_url: link,
              digest:
                "sha256:" +
                require("node:crypto")
                  .createHash("sha256")
                  .update("demo")
                  .digest("hex"),
            },
          ],
        },
      ]);
    }
    if (u.href === link) {
      globalThis.releaseCalls.push("download");
      return new Response("demo");
    }
  }
  if (u.origin === "https://example.invalid") {
    globalThis.subscriptionFlags.push(!!options.headers["x-hwid"]);
    return new Response(
      "http://127.0.0.1:18080#West\nhttp://127.0.0.1:18081#East",
    );
  }
  if (u.hostname === "127.0.0.1" && u.protocol === "http:")
    return nativeFetch(url, options);
  throw Error("Outside isolated fixture");
};
const nativeDialog = dialog.showMessageBox.bind(dialog);
dialog.showMessageBox = (win, opts) =>
  opts?.buttons?.[0] === "Отмена"
    ? Promise.resolve({
        response:
          opts.buttons[1] === "Разрешить" && !globalThis.allowSubscription
            ? 0
            : 1,
      })
    : nativeDialog(win, opts);
const { Engine } = require("../engine");
const original = Engine.prototype.start;
Engine.prototype.start = async function (...args) {
  await original.apply(this, args);
  globalThis.fixtureCore = this;
};
require("../main");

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
const nativeFetch = globalThis.fetch;
globalThis.fetch = async (url, options) => {
  const u = new URL(url);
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

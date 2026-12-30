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
const nativeDialog = dialog.showMessageBox.bind(dialog);
dialog.showMessageBox = (win, opts) =>
  opts?.buttons?.[0] === "Отмена"
    ? Promise.resolve({ response: 1 })
    : nativeDialog(win, opts);
const { Engine } = require("../engine");
const original = Engine.prototype.start;
Engine.prototype.start = async function (...args) {
  await original.apply(this, args);
  globalThis.fixtureCore = this;
};
require("../main");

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
require("../main");

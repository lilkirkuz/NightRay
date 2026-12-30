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
require("../main");

const { contextBridge, ipcRenderer } = require("electron");
contextBridge.exposeInMainWorld("request", (action, args) =>
  ipcRenderer.invoke("request", action, args),
);

contextBridge.exposeInMainWorld("onSubscriptionUpdate", (listener) =>
  ipcRenderer.on("subscription-update", () => listener()),
);

contextBridge.exposeInMainWorld("releaseRequest", (action) =>
  ipcRenderer.invoke("release", action),
);

const { contextBridge, ipcRenderer } = require("electron");
contextBridge.exposeInMainWorld("request", (action, args) =>
  ipcRenderer.invoke("request", action, args),
);

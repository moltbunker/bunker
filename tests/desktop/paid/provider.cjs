// Injected only into the isolated browser test window.
const { contextBridge, ipcRenderer } = require("electron");
contextBridge.exposeInMainWorld("ethereum", {
  request: ({ method, params }) => ipcRenderer.invoke("test-provider", method, params),
  on() {},
  removeListener() {},
});

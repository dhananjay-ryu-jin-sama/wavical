const { contextBridge, ipcRenderer } = require("electron");

contextBridge.exposeInMainWorld("benchNative", {
  openFileDialog: () => ipcRenderer.invoke("bench:open-file"),
  sendNotification: (title, body) => ipcRenderer.invoke("bench:notify", { title, body })
});

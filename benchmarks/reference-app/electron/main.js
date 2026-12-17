const path = require("path");
const { app, BrowserWindow, ipcMain, dialog, Notification } = require("electron");

app.setAppUserModelId("BenchLab.FieldNote");

function createWindow() {
  const win = new BrowserWindow({
    width: 960,
    height: 680,
    title: "FieldNote — Reference Benchmark",
    icon: path.join(__dirname, "icon.ico"),
    webPreferences: {
      preload: path.join(__dirname, "preload.js"),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true
    }
  });

  win.setMenuBarVisibility(false);
  win.loadFile(path.join(__dirname, "renderer", "index.html"));
}

ipcMain.handle("bench:open-file", async (event) => {
  const win = BrowserWindow.fromWebContents(event.sender);
  const res = await dialog.showOpenDialog(win, {
    title: "Select a document",
    properties: ["openFile"],
    filters: [{ name: "Text Documents", extensions: ["txt", "md", "json"] }]
  });
  if (res.canceled || res.filePaths.length === 0) {
    return { cancelled: true };
  }
  const filePath = res.filePaths[0];
  return {
    cancelled: false,
    fileName: path.basename(filePath),
    filePath
  };
});

ipcMain.handle("bench:notify", async (_event, payload) => {
  const title = typeof payload?.title === "string" ? payload.title : "FieldNote";
  const body = typeof payload?.body === "string" ? payload.body : "Benchmark notification test";
  if (Notification.isSupported()) {
    new Notification({ title, body }).show();
    return { ok: true };
  }
  return { ok: false, reason: "Notification not supported" };
});

app.whenReady().then(() => {
  createWindow();
  app.on("activate", () => {
    if (BrowserWindow.getAllWindows().length === 0) createWindow();
  });
});

app.on("window-all-closed", () => {
  if (process.platform !== "darwin") app.quit();
});

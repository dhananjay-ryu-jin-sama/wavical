window.benchBridge = {
  name: "Tauri",
  async openFileDialog() {
    const dialog = window.__TAURI__ && window.__TAURI__.dialog;
    if (!dialog || typeof dialog.open !== "function") {
      throw new Error("Tauri dialog plugin unavailable");
    }
    const selected = await dialog.open({
      title: "Select a document",
      multiple: false,
      filters: [{ name: "Text Documents", extensions: ["txt", "md", "json"] }]
    });
    if (!selected) {
      return { cancelled: true };
    }
    const filePath = Array.isArray(selected) ? selected[0] : selected;
    const parts = String(filePath).split(/[\\/]/);
    return {
      cancelled: false,
      fileName: parts[parts.length - 1] || filePath,
      filePath
    };
  },
  async sendNotification(title, body) {
    const notif = window.__TAURI__ && window.__TAURI__.notification;
    if (!notif || typeof notif.sendNotification !== "function") {
      throw new Error("Tauri notification plugin unavailable");
    }
    if (typeof notif.isPermissionGranted === "function") {
      let granted = await notif.isPermissionGranted();
      if (!granted && typeof notif.requestPermission === "function") {
        const perm = await notif.requestPermission();
        granted = perm === "granted";
      }
      if (!granted) {
        return { ok: false, reason: "Notification permission denied" };
      }
    }
    notif.sendNotification({ title, body });
    return { ok: true };
  }
};

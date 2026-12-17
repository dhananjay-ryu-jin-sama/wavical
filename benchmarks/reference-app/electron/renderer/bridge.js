window.benchBridge = {
  name: "Electron",
  async openFileDialog() {
    return window.benchNative.openFileDialog();
  },
  async sendNotification(title, body) {
    return window.benchNative.sendNotification(title, body);
  }
};

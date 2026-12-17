window.benchBridge = {
  name: "Wavical",
  async openFileDialog() {
    return window.wavical.invoke("dialog.openFile", {
      filterId: "text",
      title: "Select a document"
    });
  },
  async sendNotification(title, body) {
    return window.wavical.invoke("notify.send", { title, body });
  }
};

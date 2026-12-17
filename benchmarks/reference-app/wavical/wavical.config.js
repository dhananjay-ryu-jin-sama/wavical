export default {
  appId: 'bench-fieldnote',
  app: {
    name: 'FieldNote',
    version: '1.0.0',
    publisher: 'BenchLab',
    icon: 'icon.ico',
    description: 'Neutral reference benchmark application',
    appUserModelId: 'BenchLab.FieldNote'
  },
  window: {
    title: 'FieldNote — Reference Benchmark',
    width: 960,
    height: 680
  },
  capabilities: {
    'dialog.openFile': true,
    'notify.send': true
  },
  dialog: {
    filters: {
      text: { name: 'Text Documents', extensions: ['txt', 'md', 'json'] }
    }
  }
};

(function () {
  const API_BASE = "http://127.0.0.1:18420";
  const domStart = performance.now();

  function formatTs(iso) {
    if (typeof window.dayjs === "function") {
      return window.dayjs(iso).format("YYYY-MM-DD HH:mm:ss");
    }
    return String(iso || "dayjs unavailable");
  }

  async function postMark(eventName) {
    try {
      await fetch(API_BASE + "/api/mark", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          event: eventName,
          page: document.body.dataset.page || "unknown",
          clientMs: Math.round(performance.now() - domStart)
        })
      });
    } catch (_err) {
      // Test API server may not be running during manual browsing.
    }
  }

  async function loadItems() {
    const resp = await fetch(API_BASE + "/api/items");
    if (!resp.ok) {
      throw new Error("HTTP " + resp.status);
    }
    return resp.json();
  }

  async function initHome() {
    const cdnEl = document.getElementById("cdn-status");
    const apiEl = document.getElementById("api-status");
    const bridgeEl = document.getElementById("bridge-status");
    const markEl = document.getElementById("mark-status");

    requestAnimationFrame(() => {
      postMark("first_paint");
    });

    if (cdnEl) {
      cdnEl.textContent = typeof window.dayjs === "function"
        ? "Loaded (" + formatTs(new Date().toISOString()) + ")"
        : "Unavailable (offline)";
    }

    if (bridgeEl) {
      bridgeEl.textContent = window.benchBridge ? window.benchBridge.name : "Missing";
    }

    try {
      const data = await loadItems();
      if (apiEl) {
        apiEl.textContent = "OK (" + (Array.isArray(data.items) ? data.items.length : 0) + " items)";
      }
    } catch (err) {
      if (apiEl) {
        apiEl.textContent = "Offline (" + err.message + ")";
      }
    }

    await postMark("interactive");
    if (markEl) {
      markEl.textContent = "Posted first_paint and interactive marks.";
    }
  }

  async function renderFeed() {
    const metaEl = document.getElementById("feed-meta");
    const bodyEl = document.getElementById("feed-body");
    if (!bodyEl) return;

    try {
      const data = await loadItems();
      if (metaEl) {
        metaEl.textContent = "Fetched at " + formatTs(data.generatedAt);
      }
      bodyEl.innerHTML = "";
      for (const item of data.items || []) {
        const tr = document.createElement("tr");
        const cells = [
          String(item.id),
          String(item.title),
          String(item.category),
          formatTs(item.timestamp)
        ];
        for (const text of cells) {
          const td = document.createElement("td");
          td.textContent = text;
          tr.appendChild(td);
        }
        bodyEl.appendChild(tr);
      }
    } catch (err) {
      if (metaEl) {
        metaEl.textContent = "API unavailable: " + err.message;
      }
    }
  }

  function initTools() {
    const btnOpen = document.getElementById("btn-open-file");
    const btnNotify = document.getElementById("btn-notify");
    const outEl = document.getElementById("tool-output");
    if (!outEl) return;

    if (btnOpen) {
      btnOpen.addEventListener("click", async () => {
        if (!window.benchBridge) {
          outEl.textContent = "Bridge unavailable.";
          return;
        }
        outEl.textContent = "Opening native file dialog...";
        try {
          const res = await window.benchBridge.openFileDialog();
          outEl.textContent = JSON.stringify(res, null, 2);
        } catch (err) {
          outEl.textContent = "Dialog error: " + err.message;
        }
      });
    }

    if (btnNotify) {
      btnNotify.addEventListener("click", async () => {
        if (!window.benchBridge) {
          outEl.textContent = "Bridge unavailable.";
          return;
        }
        outEl.textContent = "Sending native notification...";
        try {
          const res = await window.benchBridge.sendNotification(
            "FieldNote",
            "Benchmark notification test"
          );
          outEl.textContent = JSON.stringify(res, null, 2);
        } catch (err) {
          outEl.textContent = "Notification error: " + err.message;
        }
      });
    }
  }

  document.addEventListener("DOMContentLoaded", () => {
    const page = document.body.dataset.page;
    if (page === "home") {
      initHome();
    } else if (page === "data") {
      renderFeed();
      const btnRefresh = document.getElementById("btn-refresh");
      if (btnRefresh) btnRefresh.addEventListener("click", renderFeed);
    } else if (page === "tools") {
      initTools();
    }
  });
})();

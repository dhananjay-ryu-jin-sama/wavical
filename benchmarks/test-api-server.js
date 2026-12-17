const http = require("http");

const HOST = "127.0.0.1";
const PORT = Number(process.env.BENCH_API_PORT || 18420);

let currentMarks = {
  runId: null,
  t0HrNs: null,
  firstPaintMs: null,
  interactiveMs: null,
  events: []
};

const ITEMS = [
  { id: 1, title: "Sensor Calibration Check", category: "Hardware", timestamp: "2026-12-16T08:00:00Z" },
  { id: 2, title: "Telemetry Batch #402", category: "Network", timestamp: "2026-12-16T09:15:00Z" },
  { id: 3, title: "Archive Verification", category: "Storage", timestamp: "2026-12-16T10:30:00Z" },
  { id: 4, title: "Diagnostics Snapshot", category: "System", timestamp: "2026-12-16T11:45:00Z" }
];

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type"
  });
  res.end(body);
}

const server = http.createServer((req, res) => {
  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type"
    });
    res.end();
    return;
  }

  if (req.method === "GET" && req.url === "/api/items") {
    sendJson(res, 200, {
      status: "ok",
      generatedAt: new Date().toISOString(),
      items: ITEMS
    });
    return;
  }

  if (req.method === "GET" && req.url === "/api/marks") {
    sendJson(res, 200, currentMarks);
    return;
  }

  if (req.method === "POST" && req.url === "/api/marks/reset") {
    let raw = "";
    req.on("data", (chunk) => { raw += chunk; });
    req.on("end", () => {
      let parsed = {};
      try { parsed = raw ? JSON.parse(raw) : {}; } catch (_e) {}
      currentMarks = {
        runId: parsed.runId ?? null,
        t0HrNs: process.hrtime.bigint().toString(),
        firstPaintMs: null,
        interactiveMs: null,
        events: []
      };
      sendJson(res, 200, { ok: true, runId: currentMarks.runId });
    });
    return;
  }

  if (req.method === "POST" && req.url === "/api/mark") {
    let raw = "";
    req.on("data", (chunk) => { raw += chunk; });
    req.on("end", () => {
      const nowNs = process.hrtime.bigint();
      let payload = {};
      try { payload = raw ? JSON.parse(raw) : {}; } catch (_e) {}
      let elapsedMs = null;
      if (currentMarks.t0HrNs !== null) {
        const diffNs = nowNs - BigInt(currentMarks.t0HrNs);
        elapsedMs = Number(diffNs) / 1e6;
      }
      if (payload.event === "first_paint" && currentMarks.firstPaintMs === null) {
        currentMarks.firstPaintMs = elapsedMs;
      }
      if (payload.event === "interactive" && currentMarks.interactiveMs === null) {
        currentMarks.interactiveMs = elapsedMs;
      }
      currentMarks.events.push({
        event: payload.event || "unknown",
        page: payload.page || "unknown",
        clientMs: payload.clientMs ?? null,
        elapsedMs
      });
      sendJson(res, 200, { ok: true, elapsedMs });
    });
    return;
  }

  sendJson(res, 404, { error: "Not found" });
});

server.listen(PORT, HOST, () => {
  console.log(`Benchmark test API listening on http://${HOST}:${PORT}`);
});

"use strict";

const http = require("http");
const crypto = require("crypto");
const { WebSocketServer, WebSocket } = require("ws");

const PORT = Number(process.env.PORT || 8787);
const ORIGIN = process.env.BARA_ORIGIN || "";
const PAIR_TTL = 5 * 60 * 1000;
const MAX_PAYLOAD = 1024 * 1024;

const pending = new Map();
const devices = new Map();
const browsers = new Map();
const attempts = new Map();

const now = () => Date.now();
const random = n => crypto.randomBytes(n).toString("base64url");

function sendJSON(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    "Content-Type": "application/json",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Origin": ORIGIN || "*",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS"
  });
  res.end(body);
}

function allowedOrigin(origin) {
  return !ORIGIN || origin === ORIGIN;
}

function rateLimit(ip) {
  const t = now();
  let item = attempts.get(ip);

  if (!item || t - item.time > 60000) {
    item = { time: t, count: 0 };
    attempts.set(ip, item);
  }

  item.count++;
  return item.count <= 30;
}

function readBody(req, max = 4096) {
  return new Promise((resolve, reject) => {
    let raw = "";

    req.on("data", chunk => {
      raw += chunk.toString();

      if (raw.length > max) {
        reject(new Error("Request too large"));
        req.destroy();
      }
    });

    req.on("end", () => {
      try {
        resolve(JSON.parse(raw || "{}"));
      } catch {
        reject(new Error("Invalid JSON"));
      }
    });

    req.on("error", reject);
  });
}

function findPairByToken(token) {
  for (const p of pending.values()) {
    if (p.token === token && now() - p.created < PAIR_TTL) {
      return p;
    }
  }
  return null;
}

function findPairByBrowserToken(token) {
  for (const p of pending.values()) {
    if (p.browserToken === token && p.paired &&
        now() - p.created < 30 * 60 * 1000) {
      return p;
    }
  }
  return null;
}

function safeSend(ws, data) {
  if (ws && ws.readyState === WebSocket.OPEN) {
    ws.send(JSON.stringify(data));
    return true;
  }
  return false;
}

const server = http.createServer(async (req, res) => {
  const origin = req.headers.origin || "";

  if (!allowedOrigin(origin)) {
    return sendJSON(res, 403, { error: "Origin not allowed" });
  }

  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": ORIGIN || "*",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Allow-Methods": "GET,POST,OPTIONS"
    });
    return res.end();
  }

  const url = new URL(req.url, "http://localhost");
  const ip = req.socket.remoteAddress || "unknown";

  if (req.method === "GET" && url.pathname === "/health") {
    return sendJSON(res, 200, {
      ok: true,
      service: "BARA TERMINAL RELAY",
      connectedAgents: devices.size,
      connectedBrowsers: browsers.size,
      uptime: Math.floor(process.uptime())
    });
  }

  if (!rateLimit(ip)) {
    return sendJSON(res, 429, { error: "Too many requests" });
  }

  if (req.method === "POST" && url.pathname === "/api/register") {
    try {
      const d = await readBody(req);

      const code = String(d.code || "");
      const token = String(d.token || "");
      const device = String(d.device || "Termux").slice(0, 80);

      if (!/^\d{6}$/.test(code) || token.length < 32) {
        return sendJSON(res, 400, { error: "Invalid registration" });
      }

      if (pending.has(code)) {
        return sendJSON(res, 409, { error: "Pairing code collision. Restart agent." });
      }

      const p = {
        code,
        token,
        device,
        created: now(),
        paired: false,
        browserToken: null,
        sessionId: null
      };

      pending.set(code, p);

      return sendJSON(res, 200, {
        registered: true,
        expiresIn: PAIR_TTL / 1000
      });
    } catch (e) {
      return sendJSON(res, 400, { error: e.message });
    }
  }

  if (req.method === "POST" && url.pathname === "/api/pair") {
    try {
      const d = await readBody(req, 2048);
      const code = String(d.code || "").trim();
      const p = pending.get(code);

      if (!p || now() - p.created > PAIR_TTL) {
        pending.delete(code);
        return sendJSON(res, 400, {
          error: "Pairing code invalid or expired"
        });
      }

      if (p.paired) {
        return sendJSON(res, 409, { error: "Code already used" });
      }

      p.paired = true;
      p.browserToken = random(32);
      p.sessionId = random(18);

      const agent = devices.get(p.token);

      if (agent) {
        safeSend(agent, {
          type: "paired",
          session_id: p.sessionId
        });
      }

      return sendJSON(res, 200, {
        connected: true,
        device: p.device,
        browserToken: p.browserToken
      });
    } catch (e) {
      return sendJSON(res, 400, { error: e.message });
    }
  }

  return sendJSON(res, 404, { error: "Not found" });
});

const wss = new WebSocketServer({
  noServer: true,
  maxPayload: MAX_PAYLOAD,
  perMessageDeflate: false
});

server.on("upgrade", (req, socket, head) => {
  const origin = req.headers.origin || "";

  if (!allowedOrigin(origin)) {
    socket.write("HTTP/1.1 403 Forbidden\r\n\r\n");
    return socket.destroy();
  }

  const url = new URL(req.url, "http://localhost");

  if (url.pathname === "/agent") {
    const token = url.searchParams.get("token") || "";
    const p = findPairByToken(token);

    if (!p) {
      socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
      return socket.destroy();
    }

    wss.handleUpgrade(req, socket, head, ws => {
      ws.role = "agent";
      ws.pair = p;
      ws.token = token;
      wss.emit("connection", ws, req);
    });

    return;
  }

  if (url.pathname === "/browser") {
    const token = url.searchParams.get("token") || "";
    const p = findPairByBrowserToken(token);

    if (!p) {
      socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
      return socket.destroy();
    }

    wss.handleUpgrade(req, socket, head, ws => {
      ws.role = "browser";
      ws.pair = p;
      wss.emit("connection", ws, req);
    });

    return;
  }

  socket.write("HTTP/1.1 404 Not Found\r\n\r\n");
  socket.destroy();
});

wss.on("connection", ws => {
  const p = ws.pair;

  if (ws.role === "agent") {
    const old = devices.get(ws.token);

    if (old && old !== ws) old.close();

    devices.set(ws.token, ws);

    safeSend(ws, {
      type: "agent_status",
      device: p.device
    });

    if (p.paired) {
      safeSend(ws, {
        type: "paired",
        session_id: p.sessionId
      });
    }

    const browser = browsers.get(p.browserToken);

    if (browser) {
      safeSend(browser, {
        type: "agent_status",
        device: p.device
      });
    }
  } else {
    const old = browsers.get(p.browserToken);

    if (old && old !== ws) old.close();

    browsers.set(p.browserToken, ws);

    const agent = devices.get(p.token);

    if (agent && agent.readyState === WebSocket.OPEN) {
      safeSend(agent, { type: "browser_connected" });
      safeSend(ws, {
        type: "agent_status",
        device: p.device
      });
    } else {
      safeSend(ws, {
        type: "error",
        message: "Termux agent is offline"
      });
    }
  }

  ws.on("message", data => {
    let message;

    try {
      message = JSON.parse(data.toString());
    } catch {
      return;
    }

    if (!message || typeof message !== "object" ||
        Array.isArray(message)) return;

    if (ws.role === "agent") {
      const browser = browsers.get(p.browserToken);
      safeSend(browser, message);
    } else {
      const agent = devices.get(p.token);
      if (agent && agent.readyState === WebSocket.OPEN) {
        safeSend(agent, message);
      } else {
        safeSend(ws, {
          type: "error",
          message: "Termux agent is offline"
        });
      }
    }
  });

  ws.on("close", () => {
    if (ws.role === "agent" && devices.get(ws.token) === ws) {
      devices.delete(ws.token);

      const browser = browsers.get(p.browserToken);
      safeSend(browser, {
        type: "error",
        message: "Termux agent disconnected"
      });
    }

    if (ws.role === "browser" &&
        browsers.get(p.browserToken) === ws) {
      browsers.delete(p.browserToken);
    }
  });

  ws.on("error", () => {});
});

const heartbeat = setInterval(() => {
  for (const ws of wss.clients) {
    if (ws.isAlive === false) {
      ws.terminate();
      continue;
    }

    ws.isAlive = false;
    ws.ping();
  }
}, 30000);

wss.on("connection", ws => {
  ws.isAlive = true;
  ws.on("pong", () => {
    ws.isAlive = true;
  });
});

setInterval(() => {
  for (const [code, p] of pending) {
    if (now() - p.created > 30 * 60 * 1000) {
      pending.delete(code);

      const agent = devices.get(p.token);
      if (agent) agent.close();

      const browser = browsers.get(p.browserToken);
      if (browser) browser.close();

      devices.delete(p.token);
      browsers.delete(p.browserToken);
    }
  }

  for (const [ip, item] of attempts) {
    if (now() - item.time > 10 * 60 * 1000) {
      attempts.delete(ip);
    }
  }
}, 60000).unref();

server.listen(PORT, "0.0.0.0", () => {
  console.log("================================");
  console.log("       BARA TERMINAL RELAY");
  console.log("================================");
  console.log("Port:", PORT);
  console.log("Origin:", ORIGIN || "Not restricted");
  console.log("WebSocket: enabled");
  console.log("Status: RUNNING");
});

process.on("SIGTERM", () => {
  clearInterval(heartbeat);
  wss.close();
  server.close(() => process.exit(0));
});

const express = require("express");
const cors = require("cors");
const morgan = require("morgan");
const rateLimit = require("express-rate-limit");
const { startSyslogServer } = require("./services/syslogService");
const { parseLog } = require("./services/parserService");
const { detect } = require("./services/detectionService");
const { handleThreat } = require("./services/actionService");
const { getDeviceByIP } = require("./utils/deviceHelper");
const { saveLog } = require("./services/dbService");
const { isLocalIP } = require("./utils/ipUtils");
const { runUnblockWorker } = require("./workers/unblockWorker");
const { processActivity } = require("./services/activityService");
const auth = require("./middleware/auth");
const devices = require("./config/devices");
const whitelist = require("./config/whitelist");
const dns = require("dns");
const helmet = require("helmet");
const apiRoutes = require("./routes/api");
const app = express();

dns.setDefaultResultOrder("ipv4first");

const limiter = rateLimit({
  windowMs: 1 * 60 * 1000,
  max: 60,
});

app.use(limiter);
app.use(cors());
app.use(express.json());
app.use(morgan("combined"));
app.use(helmet());

app.use("/api", auth, apiRoutes);

app.listen(3000, "127.0.0.1", () => {
  console.log("🚀 API running on http://localhost:3000");
});
console.log("🚀 Network Defense ACTIVE...");

// ==============================
// CONFIG
// ==============================
const CACHE_TTL = 60 * 60 * 1000; // 1 jam
const ACTION_DELAY = 300; // 300ms antar eksekusi
const whitelistSet = new Set(whitelist);

// ==============================
// STATE
// ==============================
const blockedCache = new Map();
const activeBlocks = new Set();
const queue = [];
let processing = false;

// ==============================
// GLOBAL ERROR HANDLER
// ==============================
process.on("uncaughtException", (err) => {
  if (err.message?.includes("!empty")) return;
  console.error("🔥 Uncaught Exception:", err);
});

process.on("unhandledRejection", (err) => {
  if (err?.message?.includes("!empty")) return;
  console.error("🔥 Unhandled Rejection:", err);
});

// ==============================
// UTIL
// ==============================
function isWhitelisted(ip) {
  return whitelistSet.has(ip);
}

function isValidIP(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;

  return parts.every((p) => {
    const num = Number(p);
    return num >= 0 && num <= 255;
  });
}

const ipCooldown = new Map();

function isCoolingDown(ip) {
  const now = Date.now();
  const last = ipCooldown.get(ip);

  if (last && now - last < 30000) return true;

  ipCooldown.set(ip, now);
  return false;
}

let lastAction = 0;

function canExecute() {
  const now = Date.now();

  if (now - lastAction < ACTION_DELAY) return false;

  lastAction = now;
  return true;
}

// ==============================
// QUEUE SYSTEM (ANTI FLOOD)
// ==============================
function addToQueue(task) {
  if (queue.length > 300) {
    console.error("⚠️ Queue overflow, dropping task");
    return;
  }
  queue.push(task);
  processQueue();
}

async function processQueue() {
  if (processing) return;
  processing = true;

  try {
    while (queue.length > 0) {
      const task = queue.shift();

      try {
        if (canExecute()) {
          await task();
        } else {
          task.retry = (task.retry || 0) + 1;

          if (task.retry > 3) {
            console.error("❌ Drop task after retry limit");
            continue;
          }
          queue.push(task);
        }
      } catch (err) {
        console.error("❌ Queue error:", err.message);
      }

      await new Promise((r) => setTimeout(r, ACTION_DELAY));
    }
  } finally {
    processing = false;
  }
}

// ==============================
// MAIN
// ==============================
async function main() {
  try {
    startSyslogServer(async (data) => {
      try {
        const { raw, deviceIP } = data;

        const device = getDeviceByIP(deviceIP);
        if (!device) {
          console.log(`⚠️ Unknown device: ${deviceIP}`);
          return;
        }

        const parsed = parseLog(raw);
        if (!parsed || typeof parsed !== "object") return;
        if (!parsed.ip || !parsed.type) return;

        const ip = parsed.ip;

        if (!isValidIP(ip)) return;

        // ==============================
        // SAVE LOG (NON BLOCKING SAFE)
        // ==============================
        saveLog({
          ip,
          type: parsed.type || "unknown",
          device: device.name,
          deviceIP: device.ip,
          raw,
          time: Date.now(),
        }).catch(() => {}); // jangan ganggu flow utama

        // ==============================
        // FILTER
        // ==============================
        if (isWhitelisted(ip)) return;
        if (isLocalIP(ip)) {
          console.log(`⚠️ Skip local IP: ${ip}`);
          return;
        }

        parsed.device = device;

        if (process.env.DEBUG === "true") {
          console.log(`📡 [${device.name}]`, parsed);
        }

        // ==============================
        // DETECTION
        // ==============================
        const activity = processActivity(parsed);

        const threat = detect(parsed);
        if (!threat) return;

        const cacheKey = `${device.ip}_${ip}`;
        const now = Date.now();

        // ==============================
        // CACHE CHECK (ANTI SPAM BLOCK)
        // ==============================
        if (isCoolingDown(ip)) {
          console.log(`⏳ Cooldown active for ${ip}`);
          return;
        }

        if (blockedCache.has(cacheKey)) {
          const last = blockedCache.get(cacheKey);
          if (now - last < CACHE_TTL) {
            return;
          }
        }

        blockedCache.set(cacheKey, now);

        console.log(`🚨 THREAT [${device.name}] IP: ${ip}`);

        // ==============================
        // QUEUE ACTION (IMPORTANT)
        // ==============================
        if (activeBlocks.has(cacheKey)) return;

        activeBlocks.add(cacheKey);

        addToQueue(async () => {
          try {
            await handleThreat(ip, device);
          } finally {
            activeBlocks.delete(cacheKey);
          }
        });
      } catch (err) {
        console.error("❌ Runtime error:", err.message);
      }
    });
  } catch (err) {
    console.error("🔥 Startup error:", err);
  }
}

setInterval(() => {
  const now = Date.now();

  for (const [key, time] of blockedCache.entries()) {
    if (now - time > CACHE_TTL) {
      blockedCache.delete(key);
    }
  }
}, 60 * 1000);

setInterval(async () => {
  try {
    await runUnblockWorker(devices);
    ipCooldown.clear();
  } catch (err) {
    console.error("Unblock worker error:", err);
  }
}, 30000);

main();

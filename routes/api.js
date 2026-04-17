const express = require("express");
const rateLimit = require("express-rate-limit");
const router = express.Router();

const auth = require("../middleware/auth");
const { getLogs } = require("../services/dbService");
const { getBlockedIPs, unblockIPManual } = require("../services/blockService");

const limiter = rateLimit({
  windowMs: 60 * 1000,
  max: 30,
  handler: (req, res) => {
    res.status(429).json({
      success: false,
      error: "Too many requests",
    });
  },
});
const unblockLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  handler: (req, res) => {
    res.status(429).json({
      success: false,
      error: "Too many unblock requests",
    });
  },
});

router.use(limiter);
router.use(auth);
router.use((req, res, next) => {
  req.id = Date.now() + "-" + Math.random();
  res.setTimeout(5000, () => {
    if (!res.headersSent) {
      res.status(503).json({
        success: false,
        error: "Request timeout",
      });
    }
  });
  res.set("X-App-Name", "Network-Defense");
  res.set("X-Version", "1.0.0");
  next();
});

function isValidIP(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;

  return parts.every((p) => {
    const n = Number(p);
    return n >= 0 && n <= 255;
  });
}

// 1. GET logs
router.get("/logs", async (req, res) => {
  try {
    const limitRaw = Number(req.query.limit);
    const limit =
      !isNaN(limitRaw) && limitRaw > 0 && limitRaw <= 100 ? limitRaw : 50;
    const logs = await getLogs(limit);
    res.json({
      success: true,
      data: logs,
    });
  } catch (err) {
    console.error("[ERROR]", {
      requestId: req.id,
      message: err.message,
      stack: err.stack,
    });
    res.status(500).json({
      success: false,
      error: "Internal server error",
    });
  }
});

// 2. GET blocked IPs
router.get("/blocked", async (req, res) => {
  try {
    const limit = 100;
    const ips = await getBlockedIPs(limit);
    res.json({
      success: true,
      data: ips,
    });
  } catch (err) {
    console.error("[ERROR]", {
      requestId: req.id,
      message: err.message,
      stack: err.stack,
    });
    res.status(500).json({
      success: false,
      error: "Internal server error",
    });
  }
});

// 3. POST unblock IP
router.post("/unblock", unblockLimiter, async (req, res) => {
  try {
    const { ip } = req.body;

    if (!ip) {
      return res.status(400).json({
        success: false,
        error: "IP required",
      });
    }

    if (!isValidIP(ip)) {
      return res.status(400).json({
        success: false,
        error: "Invalid IP",
      });
    }

    if (!req.user || req.user.role !== "admin") {
      return res.status(403).json({
        success: false,
        error: "Forbidden",
      });
    }

    const result = await unblockIPManual(ip);

    if (!result) {
      return res.status(404).json({
        success: false,
        error: "IP not found in block list",
      });
    }

    console.log(`[UNBLOCK] ${ip} by ${req.user?.id || "unknown"}`);

    res.json({
      success: true,
      message: `IP ${ip} di-unblock`,
    });
  } catch (err) {
    console.error("[ERROR]", {
      requestId: req.id,
      message: err.message,
      stack: err.stack,
    });
    res.status(500).json({
      success: false,
      error: "Internal server error",
    });
  }
});

// 4. HEALTH CHECK
router.get("/health", (req, res) => {
  res.json({
    success: true,
    status: "OK",
    uptime: process.uptime(),
    timestamp: Date.now(),
    services: {
      db: "unknown",
      worker: "unknown",
    },
  });
});

module.exports = router;

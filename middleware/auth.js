require("dotenv").config();
const crypto = require("crypto");

const API_KEYS = [
  { key: "abc", name: "clientA", active: true },
  { key: "def", name: "clientB", active: true },
];

function safeCompare(a, b) {
  if (a.length > 100 || b.length > 100) return false;

  const buffA = Buffer.from(a);
  const buffB = Buffer.from(b);

  if (buffA.length !== buffB.length) {
    return false;
  }

  return crypto.timingSafeEqual(buffA, buffB);
}

const attempts = new Map();

function isRateLimited(ip) {
  const now = Date.now();
  const data = attempts.get(ip) || { count: 0, time: now };

  if (now - data.time > 60000) {
    attempts.set(ip, { count: 1, time: now });
    return false;
  }

  data.count += 1;
  attempts.set(ip, data);

  return data.count > 20;
}

function auth(req, res, next) {
  const key = req.headers["x-api-key"];

  if (isRateLimited(req.ip)) {
    return res.status(429).json({ error: "Too many requests" });
  }

  if (!key || typeof key !== "string") {
    return res.status(401).json({
      error: "API key required",
    });
  }

  const valid = API_KEYS.some((k) => safeCompare(k, key));

  if (!valid) {
    const hash = crypto
      .createHash("sha256")
      .update(key)
      .digest("hex")
      .slice(0, 8);

    console.warn(`❌ Invalid API key [${hash}] from ${req.ip}`);
    return res.status(403).json({
      error: "Invalid API key",
    });
  }

  console.log(`✅ Auth success from ${req.ip}`);

  next();
}

module.exports = auth;

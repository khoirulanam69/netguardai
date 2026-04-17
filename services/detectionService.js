const { isLocalIP, normalizeIP } = require("../utils/ipUtils");
const whitelist = require("../config/whitelist");

// ==============================
// STATE
// ==============================
const attempts = new Map();
const blocked = new Map();
const banCount = new Map();
const alerted = new Map();
const processing = new Set();
const whitelistSet = new Set(whitelist);

// ==============================
// CONFIG (PRODUCTION SAFE)
// ==============================
const WINDOW_TIME = 70 * 1000;
const MAX_ATTEMPTS = 10;
const COOLDOWN_TIME = 5 * 60 * 1000;
const ALERT_COOLDOWN = 2 * 60 * 1000;

let globalTriggers = [];

let stats = {
  blocked: 0,
  severe: 0,
  suspicious: 0,
  totalRequests: 0,
};

function getGlobalLimit() {
  return Math.min(500, Math.max(50, globalTriggers.length * 2));
}

function isGlobalLimited(now) {
  globalTriggers = globalTriggers.filter((t) => now - t < 60000);
  return globalTriggers.length >= getGlobalLimit();
}

// ==============================
// UTIL
// ==============================
function isWhitelisted(ip) {
  return whitelistSet.has(ip);
}

function shouldAlert(ip, now) {
  if (alerted.has(ip) && now - alerted.get(ip) < ALERT_COOLDOWN) {
    return false;
  }

  alerted.set(ip, now);
  return true;
}

let gIndex = 0;

function pushGlobalTrigger(now) {
  globalTriggers.push(now);

  while (globalTriggers[gIndex] && now - globalTriggers[gIndex] > 60000) {
    gIndex++;
  }

  if (gIndex > 1000) {
    globalTriggers = globalTriggers.slice(gIndex);
    gIndex = 0;
  }
}

// ==============================
// MAIN DETECTION
// ==============================
function detect(log) {
  if (!log || !log.ip) return null;

  const rawIP = log.ip;
  const ip = String(normalizeIP(rawIP)).trim();
  const now = Date.now();
  const MAX_TRACKED_IP = 10000;

  stats.totalRequests++;

  if (!ip) {
    if (process.env.DEBUG === "true") {
      console.log("⚠️ Invalid IP:", rawIP);
    }
    return null;
  }

  if (attempts.size > MAX_TRACKED_IP) {
    const keys = attempts.keys();

    for (let i = 0; i < 1000; i++) {
      const key = keys.next().value;
      if (!key) break;
      attempts.delete(key);
    }
  }

  // ==============================
  // FILTER
  // ==============================
  if (isWhitelisted(ip)) return null;
  if (isLocalIP(ip)) return null;

  if (blocked.has(ip) && now < blocked.get(ip)) {
    return null;
  }

  if (isGlobalLimited(now)) return null;

  if (processing.has(ip)) return null;

  // ==============================
  // BRUTE FORCE DETECTION
  // ==============================
  if (log.type === "login_fail") {
    if (!attempts.has(ip)) {
      attempts.set(ip, []);
    }

    const arr = attempts.get(ip);
    arr.push(now);

    while (arr.length && now - arr[0] > WINDOW_TIME) {
      arr.shift();
    }
    const filtered = arr;
    attempts.set(ip, filtered);

    if (filtered.length >= 50) {
      const count = (banCount.get(ip) || 0) + 2; // lebih berat
      banCount.set(ip, count);

      const dynamicCooldown = Math.min(
        COOLDOWN_TIME * (1 + count * 0.5),
        24 * 60 * 60 * 1000,
      );

      blocked.set(ip, now + dynamicCooldown);
      attempts.delete(ip);

      pushGlobalTrigger(now);

      processing.add(ip);

      if (processing.size > 500) {
        let i = 0;
        for (const v of processing) {
          processing.delete(v);
          if (++i >= 200) break;
        }
      }

      setTimeout(() => {
        processing.delete(ip);
      }, 3000);

      stats.severe++;

      if (!shouldAlert(ip, now)) return null;

      return {
        type: "severe_attack",
        ip,
        attempts: filtered.length,
        time: now,
        severity: "high",
        blockedUntil: now + dynamicCooldown,
        banLevel: count,
        reason: "too_many_login_fail",
      };
    } else if (filtered.length >= MAX_ATTEMPTS) {
      const count = (banCount.get(ip) || 0) + 1;
      banCount.set(ip, count);

      const dynamicCooldown = Math.min(COOLDOWN_TIME * count, 60 * 60 * 1000);

      blocked.set(ip, now + dynamicCooldown);
      attempts.delete(ip);

      pushGlobalTrigger(now);

      processing.add(ip);

      setTimeout(() => {
        processing.delete(ip);
      }, 3000);

      if (!shouldAlert(ip, now)) return null;

      stats.blocked++;

      return {
        type: "brute_force",
        ip,
        attempts: filtered.length,
        time: now,
        severity: "medium",
        blockedUntil: now + dynamicCooldown,
        banLevel: count,
        reason: "too_many_login_fail",
      };
    } else if (filtered.length >= 5) {
      if (!shouldAlert(ip, now)) return null;

      stats.suspicious++;

      return {
        type: "suspicious_activity",
        ip,
        attempts: filtered.length,
        time: now,
        severity: "low",
        reason: "early_bruteforce_pattern",
      };
    }
  }

  return null;
}

// ==============================
// CLEANUP MEMORY
// ==============================
setInterval(() => {
  const now = Date.now();

  // cleanup attempts
  for (const [ip, arr] of attempts.entries()) {
    const filtered = arr.filter((t) => now - t < WINDOW_TIME);

    if (filtered.length === 0) {
      attempts.delete(ip);
    } else {
      attempts.set(ip, filtered);
    }
  }

  // cleanup blocked
  for (const [ip, expiry] of blocked.entries()) {
    if (now > expiry) {
      blocked.delete(ip);
    }
  }

  // cleanup alert cooldown
  for (const [ip, time] of alerted.entries()) {
    if (now - time > ALERT_COOLDOWN) {
      alerted.delete(ip);
    }
  }

  // safety cleanup
  if (processing.size > 1000) {
    console.log("⚠️ Processing overflow, force cleanup...");
    processing.clear();
  }

  if (process.env.DEBUG === "true") {
    console.log("🧹 Cleanup memory jalan");
  }
}, 60 * 1000);

setInterval(
  () => {
    for (const [ip, count] of banCount.entries()) {
      if (count <= 1) {
        banCount.delete(ip);
      } else {
        banCount.set(ip, count - 1);
      }
    }
  },
  10 * 60 * 1000,
);

// ==============================
module.exports = { detect, stats };

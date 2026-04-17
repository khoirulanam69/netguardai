const { blockIP } = require("./mikrotikService");
const { sendAlertQueue } = require("./telegramService");
const { isLocalIP } = require("../utils/ipUtils");
const { addBlockedIP } = require("./blockService");

// ==============================
// STATE
// ==============================
const blockedMap = new Map(); // key: deviceIP:ip → timestamp
const lastBlockTime = new Map(); // rate limit per IP
const lastDeviceAction = new Map(); // rate limit per device
const activeBlocks = new Map();

// ==============================
// CONFIG (PRODUCTION SAFE)
// ==============================
const BLOCK_DURATION = 60 * 60 * 1000; // 1 jam block
const MAX_BLOCK = 200; // max total IP diblock
const GLOBAL_DELAY = 500; // delay minimal antar action

// ==============================
// UTIL
// ==============================
function makeKey(deviceIP, ip) {
  return `${deviceIP}:${ip}`;
}

function canExecuteDevice(deviceIP) {
  const now = Date.now();

  if (!lastDeviceAction.has(deviceIP)) {
    lastDeviceAction.set(deviceIP, now);
    return true;
  }

  const last = lastDeviceAction.get(deviceIP);

  if (now - last < GLOBAL_DELAY) return false;

  lastDeviceAction.set(deviceIP, now);
  return true;
}

function canBlockIP(key) {
  const now = Date.now();

  if (!lastBlockTime.has(key)) {
    lastBlockTime.set(key, now);
    return true;
  }

  const last = lastBlockTime.get(key);

  if (now - last < BLOCK_DURATION) {
    return false;
  }

  lastBlockTime.set(key, now);
  return true;
}

function getDeviceBlockCount(deviceIP) {
  let count = 0;
  for (let key of blockedMap.keys()) {
    if (key.startsWith(deviceIP + ":")) count++;
  }
  return count;
}

// ==============================
// MAIN ACTION
// ==============================
async function handleThreat(ip, device) {
  const key = makeKey(device.ip, ip);

  try {
    // ==============================
    // SAFETY CHECK
    // ==============================
    if (isLocalIP(ip)) {
      console.log(`⚠️ Skip local IP: ${ip}`);
      return;
    }

    if (activeBlocks.has(key)) {
      console.log(`⏭️ Skip, already processing: ${ip}`);
      return;
    }
    activeBlocks.set(key, true);

    if (!canExecuteDevice(device.ip)) {
      console.log(`⏳ Device rate limit: ${device.name}`);
      return;
    }

    if (!canBlockIP(key)) {
      console.log(`⏭️ Skip block (rate limit): ${ip}`);
      return;
    }

    if (getDeviceBlockCount(device.ip) >= MAX_BLOCK) {
      console.log(`⚠️ Max block per device reached: ${device.name}`);
      return;
    }

    // ==============================
    // CACHE CHECK
    // ==============================
    if (blockedMap.has(key)) {
      const last = blockedMap.get(key);
      if (Date.now() - last < BLOCK_DURATION) {
        console.log(
          JSON.stringify({
            event: "skip_block",
            ip,
            device: device.name,
            time: new Date().toISOString(),
          }),
        );
        return;
      }
    }

    // ==============================
    // EXECUTE BLOCK
    // ==============================
    blockedMap.set(key, Date.now());
    let success = false;

    try {
      success = await blockIP(ip, device);
    } catch (err) {
      blockedMap.delete(key);
      throw err;
    }

    if (!success) {
      blockedMap.delete(key);
    }

    if (success) {
      await addBlockedIP(ip, device.ip, BLOCK_DURATION);

      console.log(`🚫 [${device.name}] Blocked IP ${ip}`);

      sendAlertQueue({
        ip: ip,
        type: "brute_force",
        device: device.name,
      });
    } else {
      console.log(`⚠️ IP ${ip} kemungkinan sudah diblok`);
    }
  } catch (err) {
    console.error("❌ handleThreat error:", err.message);
  } finally {
    activeBlocks.delete(key);
  }
}

setInterval(
  () => {
    const now = Date.now();

    for (let [key, time] of blockedMap.entries()) {
      if (now - time > BLOCK_DURATION) {
        blockedMap.delete(key);
      }
    }

    for (let [key, time] of lastBlockTime.entries()) {
      if (now - time > BLOCK_DURATION) {
        lastBlockTime.delete(key);
      }
    }

    for (let [key, time] of lastDeviceAction.entries()) {
      if (now - time > BLOCK_DURATION) {
        lastDeviceAction.delete(key);
      }
    }

    if (process.env.NODE_ENV !== "production") {
      console.log("🧹 Cache cleaned");
    }
  },
  5 * 60 * 1000,
);

// ==============================
module.exports = { handleThreat };

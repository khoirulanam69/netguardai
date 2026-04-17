const {
  getExpiredBlocks,
  markUnblocked,
  markFailed,
} = require("../services/blockService");
const { unblockIP } = require("../services/mikrotikService");
const { sendAlertQueue } = require("../services/telegramService");

async function retryUnblock(ip, device, maxRetry = 3) {
  for (let i = 0; i < maxRetry; i++) {
    const success = await unblockIP(ip, device);
    if (success) return true;
  }
  return false;
}

async function runUnblockWorker(devices) {
  try {
    const expired = await getExpiredBlocks();

    const deviceMap = Object.fromEntries(devices.map((d) => [d.ip, d]));

    for (const row of expired) {
      const { ip, device_ip, status } = row;

      if (status !== "blocked") continue;

      const device = deviceMap[device_ip];
      if (!device) continue;

      const success = await retryUnblock(ip, device);

      if (success) {
        console.log(`🔓 [${device.name}] Unblocked IP ${ip}`);

        await markUnblocked(ip, device_ip);

        sendAlertQueue(`✅ [${device.name}] IP ${ip} di-unblock`);
      } else {
        console.error(`❌ [${device.name}] Gagal unblock IP ${ip}`);

        await markFailed(ip, device_ip);
      }
    }
  } catch (err) {
    console.error("❌ Worker error:", err.message);
  }
}

module.exports = { runUnblockWorker };

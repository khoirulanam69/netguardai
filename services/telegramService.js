const axios = require("axios");
const https = require("https");
const config = require("../config/config");

let queue = [];
let isProcessing = false;

const TELEGRAM_URL = `https://api.telegram.org/bot${config.telegram.token}/sendMessage`;

const agent = new https.Agent({
  keepAlive: true,
  maxSockets: 5,
});

process.on("SIGINT", async () => {
  console.log("Shutting down...");

  const timeout = Date.now() + 10000; // max 10 detik

  while ((queue.length > 0 || isProcessing) && Date.now() < timeout) {
    console.log("⏳ Menunggu queue selesai...");
    await delay(1000);
  }

  process.exit();
});

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function formatMessage(data) {
  let emoji = "⚠️";

  if (data.type === "brute_force") emoji = "🚫";
  if (data.type === "port_scan") emoji = "🛑";

  return `
${emoji} <b>SECURITY ALERT</b>
━━━━━━━━━━━━━━
<b>Device:</b> ${data.device || "-"}
<b>IP:</b> ${data.ip}
<b>Type:</b> ${data.type}
<b>Time:</b> ${new Date().toLocaleString()}
`;
}

const recentMessages = new Map();

function isDuplicate(data) {
  const now = Date.now();
  const key = `${data.ip}-${data.type}`;

  if (recentMessages.has(key)) {
    const last = recentMessages.get(key);

    if (now - last < 60000) return true;
  }

  recentMessages.set(key, now);
  return false;
}

async function sendAlert(message) {
  let retry = 0;

  while (retry < 5) {
    try {
      const res = await axios.post(
        TELEGRAM_URL,
        {
          chat_id: config.telegram.chatId,
          text: message,
          parse_mode: "HTML",
        },
        {
          timeout: 15000,
          httpsAgent: agent,
        },
      );

      console.log("✅ Telegram sent");
      return res.data;
    } catch (err) {
      const errorCode = err.response?.status;
      const errorData = err.response?.data;

      // ❌ ERROR YANG TIDAK PERLU RETRY
      if (
        errorCode === 400 || // bad request
        errorCode === 403 || // forbidden
        errorCode === 404 // not found
      ) {
        console.error("❌ Telegram fatal error:", errorData);
        return; // STOP total
      }

      // ⏳ RETRY ONLY FOR NETWORK / RATE LIMIT
      let waitTime = 2000 * (retry + 1);

      if (errorData?.error_code === 429) {
        waitTime = (errorData.parameters?.retry_after || 2) * 1000;
      }

      console.log(`🔁 Retry ${retry + 1} in ${waitTime} ms`);

      await delay(waitTime);
      retry++;
    }
  }

  console.error("❌ Gagal kirim setelah 5x retry");
}

async function processQueue() {
  if (isProcessing) return;

  isProcessing = true;

  while (queue.length > 0) {
    const { message } = queue.shift();

    try {
      await sendAlert(message);
    } catch (e) {
      console.error("Queue send failed:", e.message);
    }

    await delay(1500);
  }

  isProcessing = false;
}

const MAX_QUEUE = 100;

function sendAlertQueue(data) {
  const message = formatMessage(data);

  if (isDuplicate(data)) {
    console.log("🚫 Duplicate alert skipped");
    return;
  }

  if (queue.length >= MAX_QUEUE) {
    console.log("⚠️ Queue penuh, skip:", data);
    return;
  }

  queue.push({ message });
  processQueue();
}

setInterval(() => {
  const now = Date.now();

  for (let [msg, time] of recentMessages) {
    if (now - time > 5 * 60 * 1000) {
      recentMessages.delete(msg);
    }
  }
}, 60000);

module.exports = { sendAlertQueue };

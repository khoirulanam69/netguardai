const dgram = require("dgram");
const crypto = require("crypto");

const server = dgram.createSocket("udp4");

const rateLimit = {};
const highQueue = [];
const normalQueue = [];

let logHandler = null;
let processed = 0;
let isProcessing = false;
const IMPORTANT_KEYWORDS = /(login|failure|error|firewall|invalid)/;
const BATCH_SIZE = 10;

setInterval(() => {
  console.log(`Processed logs/sec: ${processed}`);
  processed = 0;
}, 1000);

setInterval(async () => {
  const totalQueueLength = getQueueLength();

  if (isProcessing || totalQueueLength === 0 || !logHandler) return;

  isProcessing = true;

  if (totalQueueLength > 10000) {
    console.log("⚠️ Queue overflow, trimming");

    let overflow = totalQueueLength - 10000;

    const removedLow = Math.min(overflow, normalQueue.length);
    normalQueue.splice(0, removedLow);
    overflow -= removedLow;

    if (overflow > 0) {
      highQueue.splice(0, overflow);
    }
  }

  const batch = [];

  while (
    batch.length < BATCH_SIZE &&
    (highQueue.length || normalQueue.length)
  ) {
    if (highQueue.length) {
      batch.push(highQueue.shift());
    } else {
      batch.push(normalQueue.shift());
    }
  }

  try {
    await Promise.all(
      batch.map(async (item) => {
        try {
          await logHandler(item);
          processed++;
        } catch (err) {
          console.error("Handler error:", err);
        }
      }),
    );
  } catch (err) {
    console.error("Batch error:", err);
  }

  isProcessing = false;
}, 100);

function getQueueLength() {
  return highQueue.length + normalQueue.length;
}

function isFlood(ip) {
  const now = Date.now();

  if (!rateLimit[ip]) {
    rateLimit[ip] = { count: 1, time: now };
    return false;
  }

  if (now - rateLimit[ip].time > 1000) {
    rateLimit[ip] = { count: 1, time: now };
    return false;
  }

  rateLimit[ip].count++;

  return rateLimit[ip].count > 50;
}

function startSyslogServer(onLog) {
  logHandler = onLog;

  server.on("message", (msg, rinfo) => {
    if (!msg || msg.length === 0) return;

    const id = crypto.randomUUID();
    const rawLog = msg.toString().toLowerCase();
    const deviceIP = rinfo.address;
    let priority = 1;

    if (!IMPORTANT_KEYWORDS.test(rawLog)) return;

    if (isFlood(deviceIP)) {
      console.log(`⚠️ Flood detected from ${deviceIP}`);
      return;
    }

    if (rawLog.includes("login") || rawLog.includes("failure")) {
      priority = 3;
    } else if (rawLog.includes("firewall")) {
      priority = 2;
    }

    const totalQueueLength = getQueueLength();

    if (totalQueueLength > 5000 && priority < 3) {
      if (Math.random() > 0.5) return;
    }

    const DEBUG = false;

    if (DEBUG) {
      console.log(`[${deviceIP}] ${rawLog}`);
    }

    const item = { id, raw: rawLog, deviceIP, priority, timestamp: Date.now() };

    if (priority >= 2) {
      highQueue.push(item);
    } else {
      normalQueue.push(item);
    }
  });

  server.on("listening", () => {
    const address = server.address();
    console.log(
      `🚀 Syslog server running on ${address.address}:${address.port}`,
    );
  });

  server.on("error", (err) => {
    console.error("Syslog error:", err);
    server.close();
  });

  server.bind(process.env.SYSLOG_PORT || 5514, "0.0.0.0");
}

setInterval(() => {
  const now = Date.now();

  for (let ip in rateLimit) {
    if (now - rateLimit[ip].time > 60000) {
      delete rateLimit[ip];
    }
  }
}, 60000);

setInterval(() => {
  console.log(`Queue size: ${getQueueLength()}`);
}, 10000);

module.exports = { startSyslogServer };

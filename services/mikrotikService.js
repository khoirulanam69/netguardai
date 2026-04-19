const { RouterOSAPI } = require("node-routeros");

const connections = {};
const recentBlocks = new Map();
const knownBlocked = new Map();

function isRecentlyBlocked(key) {
  const now = Date.now();
  const last = recentBlocks.get(key);

  if (last && now - last < 60000) return true;

  recentBlocks.set(key, now);
  return false;
}

async function isAlive(api) {
  try {
    await api.write("/system/identity/print");
    return true;
  } catch {
    return false;
  }
}

function getTimeout(type) {
  switch (type) {
    case "bruteforce":
      return "1h";
    case "portscan":
      return "30m";
    case "ddos":
      return "10m";
    default:
      return "15m";
  }
}

function delay(ms) {
  return new Promise((res) => setTimeout(res, ms));
}

async function safeWrite(api, cmd, params, retry = 2) {
  try {
    return await api.write(cmd, params);
  } catch (err) {
    if (retry > 0) {
      const baseDelay = 300;

      await delay(baseDelay * Math.pow(2, 2 - retry));
      return await safeWrite(api, cmd, params, retry - 1);
    }
    throw err;
  }
}

async function connectMikrotik(device) {
  const key = device.ip;

  try {
    if (connections[key]) {
      const alive = await isAlive(connections[key]);
      if (alive) return connections[key];

      try {
        connections[key].close();
      } catch {}
      delete connections[key];
    }

    const conn = new RouterOSAPI({
      host: device.management_ip,
      user: device.user,
      password: device.pass,
      port: device.port || 8728,
      timeout: 10000,
      keepalive: true,
    });

    await conn.connect();

    console.log(`✅ Connected to ${device.name}`);

    connections[key] = conn;
    return conn;
  } catch (err) {
    console.error(`❌ Connect failed ${device.name}:`, err.message);
    throw err;
  }
}

async function blockIP(ip, device, type = "bruteforce", list = "blacklist") {
  const key = `${device.ip}-${ip}`;
  const timeout = getTimeout(type);

  if (isRecentlyBlocked(key)) return false;

  if (knownBlocked.has(key)) return false;

  try {
    const api = await connectMikrotik(device);

    const existing = await safeWrite(api, "/ip/firewall/address-list/find", [
      `?list=${list}`,
      `?address=${ip}`,
    ]);

    const found = existing.some((e) => e.ret && e.ret !== "");

    if (found) {
      console.log(`⚠️ [${device.name}] IP ${ip} sudah ada`);
      return false;
    }

    await safeWrite(api, "/ip/firewall/address-list/add", [
      `=list=${list}`,
      `=address=${ip}`,
      `=timeout=${timeout}`,
      `=comment=AI:bruteforce:${ip}:${Date.now()}`,
    ]);

    knownBlocked.set(key, Date.now());

    console.log(`🚫 [${device.name}] Blocked IP ${ip} (${list})`);
    return true;
  } catch (err) {
    console.error(`❌ [${device.name}] Block error:`, err.message);
    if (connections[device.ip]) {
      try {
        connections[device.ip].close();
      } catch {}
      delete connections[device.ip];
    }
    return false;
  }
}

async function unblockIP(ip, device, list = "blacklist") {
  const key = `${device.ip}-${ip}`;
  if (knownBlocked.has(key)) return false;

  try {
    const api = await connectMikrotik(device);

    const result = await safeWrite(api, "/ip/firewall/address-list/print", [
      `?list=${list}`,
      `?address=${ip}`,
    ]);

    if (!result.length) {
      console.log(`ℹ️ [${device.name}] IP ${ip} tidak ada`);
      return false;
    }

    for (let item of result) {
      await safeWrite(api, "/ip/firewall/address-list/remove", [
        `=.id=${item[".id"]}`,
      ]);
    }

    knownBlocked.delete(key);

    console.log(`✅ [${device.name}] Unblocked IP ${ip}`);
    return true;
  } catch (err) {
    console.error(`❌ [${device.name}] Unblock error:`, err.message);
    if (connections[device.ip]) {
      try {
        connections[device.ip].close();
      } catch {}
      delete connections[device.ip];
    }
    return false;
  }
}

setInterval(() => {
  const now = Date.now();
  for (let [key, time] of recentBlocks.entries()) {
    if (now - time > 60000) {
      recentBlocks.delete(key);
    }
  }

  for (let [key, time] of knownBlocked.entries()) {
    if (now - time > 3600000) {
      knownBlocked.delete(key);
    }
  }
}, 60000);

module.exports = { blockIP, unblockIP };

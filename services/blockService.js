const pool = require("../config/db");

function isValidIP(ip) {
  const parts = ip.split(".");
  if (parts.length !== 4) return false;

  return parts.every((part) => {
    const num = Number(part);
    return num >= 0 && num <= 255;
  });
}

async function addBlockedIP(ip, deviceIP, durationMs) {
  const expiresAt = new Date(Date.now() + durationMs);

  if (
    !isValidIP(ip) ||
    !isValidIP(deviceIP) ||
    typeof durationMs !== "number" ||
    durationMs <= 1000 ||
    durationMs > 24 * 60 * 60 * 1000
  ) {
    return false;
  }

  try {
    const result = await pool.query(
      `INSERT INTO blocked_ips (ip, device_ip, expires_at) 
       VALUES ($1, $2, $3)
       ON CONFLICT (ip, device_ip) 
       DO UPDATE SET 
         expires_at = GREATEST(blocked_ips.expires_at, EXCLUDED.expires_at), last_seen = NOW()
       RETURNING *`,
      [ip, deviceIP, expiresAt],
    );

    console.log({
      event: "BLOCK_IP",
      ip,
      deviceIP,
      expiresAt,
      time: new Date().toISOString(),
    });

    return true;
  } catch (err) {
    console.error("❌ Error blocking IP:", err.message);
    return false;
  }
}

async function getActiveBlockedIPs() {
  const result = await pool.query(
    `SELECT * FROM blocked_ips WHERE expires_at > NOW() ORDER BY expires_at ASC LIMIT 100`,
  );
  return result.rows;
}

async function getExpiredBlocks() {
  const result = await pool.query(
    `SELECT * FROM blocked_ips WHERE expires_at <= NOW() ORDER BY expires_at ASC LIMIT 100`,
  );
  return result.rows;
}

async function removeBlockedIP(ip, deviceIP) {
  if (!ip || !deviceIP) return;

  try {
    const result = await pool.query(
      "DELETE FROM blocked_ips WHERE ip = $1 AND device_ip = $2",
      [ip, deviceIP],
    );
    return result.rowCount > 0;
  } catch (err) {
    console.error("❌ Error removing IP:", err.message);
    return false;
  }
}

async function cleanupExpired() {
  const result = await pool.query(
    `DELETE FROM blocked_ips 
     WHERE id IN (
     SELECT id FROM blocked_ips
     WHERE expires_at <= NOW() - INTERVAL '1 day'
     LIMIT 100 
     )`,
  );
  console.log({
    event: "CLEANUP",
    deleted: result.rowCount,
  });
  return result.rowCount;
}

module.exports = {
  addBlockedIP,
  getActiveBlockedIPs,
  getExpiredBlocks,
  removeBlockedIP,
  cleanupExpired,
};

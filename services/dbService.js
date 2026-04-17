const pool = require("../config/db");

const recentLogs = new Map();

const VALID_TYPES = ["login_fail", "scan", "ddos"];

function normalizeType(type) {
  return VALID_TYPES.includes(type) ? type : "unknown";
}

function isDuplicate(ip, type) {
  const normalizedType = normalizeType(type);
  const key = `${ip}_${normalizedType}`;
  const now = Date.now();

  if (recentLogs.has(key)) {
    const last = recentLogs.get(key);
    if (now - last < 5000) return true;
  }

  recentLogs.set(key, now);
  return false;
}

function isValidIP(ip) {
  const regex =
    /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  return regex.test(ip);
}

async function saveLog(data) {
  try {
    if (!data || !data.ip) return false;

    if (!isValidIP(data.ip)) {
      console.warn("⚠️ Invalid IP format:", data.ip);
      return false;
    }

    const type = normalizeType(data.type);

    if (isDuplicate(data.ip, type)) return false;

    await pool.query(
      `INSERT INTO logs (ip, type, device, raw, severity)
       VALUES ($1, $2, $3, $4, $5)`,
      [
        data.ip,
        type,
        data.device || "unknown",
        data.raw || "",
        data.severity || "low",
      ],
    );

    return true;
  } catch (err) {
    console.error("❌ DB saveLog error:", err.message);
    return false;
  }
}

/**
 * Ambil log terbaru
 */
async function getLatestLogs(limit = 100) {
  try {
    limit = Math.min(limit, 100);
    const result = await pool.query(
      `SELECT * FROM logs
       ORDER BY created_at DESC
       LIMIT $1`,
      [limit],
    );

    return {
      data: result.rows,
      error: false,
    };
  } catch (err) {
    console.error("❌ DB getLogs error:", err.message);
    return {
      data: [],
      error: true,
      message: err.message,
    };
  }
}

async function getLogs(page = 1, limit = 50) {
  try {
    limit = Math.min(limit, 100);
    const offset = (page - 1) * limit;

    const [data, count] = await Promise.all([
      pool.query(
        `SELECT * FROM logs
       ORDER BY created_at DESC
       LIMIT $1 OFFSET $2`,
        [limit, offset],
      ),
      pool.query(`SELECT COUNT(*) FROM logs`),
    ]);

    return {
      data: data.rows,
      total: parseInt(count.rows[0].count),
      page,
      limit,
      error: false,
    };
  } catch (err) {
    return {
      data: [],
      total: 0,
      error: true,
      message: err.message,
    };
  }
}

setInterval(() => {
  const now = Date.now();

  for (const [key, time] of recentLogs.entries()) {
    if (now - time > 60000) {
      recentLogs.delete(key);
    }
  }
}, 60000);

module.exports = {
  saveLog,
  getLatestLogs,
  getLogs,
};

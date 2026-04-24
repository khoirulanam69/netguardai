const pool = require("../config/db");

const recentLogs = new Map();

const VALID_TYPES = [
  "login_fail",
  "scan",
  "ddos",
  "firewall",
  "connection",
  "unknown",
];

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

function mapSeverity(type, confidence) {
  if (type === "login_fail" && confidence > 0.8) return "medium";
  if (type === "scan") return "medium";
  if (type === "ddos") return "high";
  return "low";
}

async function getStats24h() {
  try {
    const result = await pool.query(`
      SELECT 
        COUNT(*) as total,
        COUNT(DISTINCT ip) as unique_ips,
        SUM(CASE WHEN severity = 'high' THEN 1 ELSE 0 END) as high_risk
      FROM logs
      WHERE created_at > NOW() - INTERVAL '24 hours'
    `);

    return result.rows[0];
  } catch (err) {
    console.error("❌ stats error:", err.message);
    return null;
  }
}

async function getTopIPs() {
  const result = await pool.query(`
    SELECT ip, COUNT(*) as total
    FROM logs
    GROUP BY ip
    ORDER BY total DESC
    LIMIT 10
  `);

  return result.rows;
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

    const severity = mapSeverity(type, data.confidence);

    await pool.query(
      `INSERT INTO logs (ip, type, device, raw, severity, category, confidence)
       VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        data.ip,
        type,
        data.device || "unknown",
        data.raw || "",
        severity || "low",
        data.category || "other",
        data.confidence || 0,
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

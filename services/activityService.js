const { saveLog } = require("./dbService");

// cache sederhana untuk statistik realtime
const stats = {
  total: 0,
  byType: {},
  byCategory: {},
  uniqueIPs: new Set(),
};

function processActivity(parsed) {
  if (!parsed || !parsed.ip) return null;

  // =========================
  // BUILD ACTIVITY OBJECT
  // =========================
  const activity = {
    ip: parsed.ip,
    type: parsed.type || "unknown",
    category: parsed.category || "other",
    confidence: parsed.confidence || 0,
    time: Date.now(),
  };

  // =========================
  // SAVE KE DATABASE
  // =========================
  saveLog({
    ip: activity.ip,
    type: activity.type,
    category: activity.category,
    confidence: activity.confidence,
    device: activity.device,
    raw: activity.raw,
  });

  // =========================
  // UPDATE STATS (IN-MEMORY)
  // =========================
  stats.total++;

  stats.byType[activity.type] = (stats.byType[activity.type] || 0) + 1;

  stats.byCategory[activity.category] =
    (stats.byCategory[activity.category] || 0) + 1;

  stats.uniqueIPs.add(activity.ip);

  return activity;
}

// =========================
// GET STATS (UNTUK DASHBOARD)
// =========================
function getStats() {
  return {
    total: stats.total,
    byType: stats.byType,
    byCategory: stats.byCategory,
    uniqueIPs: stats.uniqueIPs.size,
  };
}

module.exports = {
  processActivity,
  getStats,
};

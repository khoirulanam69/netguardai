function extractIP(log) {
  // prioritas source
  const patterns = [
    /src-address=([0-9.]+)/i,
    /SRC=([0-9.]+)/i,
    /src=([0-9.]+)/i,
    /from ([0-9.]+)/i, // fallback umum
  ];

  for (let p of patterns) {
    const m = log.match(p);
    if (m) return m[1];
  }

  // generic fallback (strict-ish)
  const generic = log.match(
    /\b(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}\b/,
  );

  return generic ? generic[0] : null;
}

function parseLog(log) {
  const lowerLog = log.toLowerCase();

  const result = {
    type: null,
    ip: null,
    raw: log,
    confidence: 0,
    category: null, // tambahan
  };

  // =========================
  // FILTER NOISE (early exit)
  // =========================
  if (
    lowerLog.includes("dhcp") ||
    lowerLog.includes("dns") ||
    lowerLog.includes("ntp")
  ) {
    return result;
  }

  // =========================
  // LOGIN FAILURE
  // =========================
  if (/login failure/i.test(log)) {
    const ip = extractIP(log);

    if (ip) {
      result.type = "login_fail";
      result.ip = ip;
      result.confidence = 0.9;
      result.category = "auth";
      return result;
    }
  }

  // =========================
  // FIREWALL
  // =========================
  if (/firewall/i.test(log)) {
    const ip = extractIP(log);

    if (ip) {
      result.type = "firewall";
      result.ip = ip;
      result.confidence = 0.7;

      // kategori tambahan
      if (/drop/i.test(log)) result.category = "drop";
      else if (/forward/i.test(log)) result.category = "forward";
      else result.category = "other";

      return result;
    }
  }

  // =========================
  // GENERIC FALLBACK
  // =========================
  const ip = extractIP(log);

  if (ip) {
    result.type = "unknown";
    result.ip = ip;
    result.confidence = 0.3;
  }

  return result;
}

module.exports = { parseLog };

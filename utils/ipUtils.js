const net = require("net");

// ==============================
// NORMALIZE IP
// ==============================
function normalizeIP(ip) {
  if (!ip || typeof ip !== "string") return null;

  ip = ip.trim();

  // handle IPv4 mapped IPv6
  if (ip.startsWith("::ffff:")) {
    ip = ip.replace("::ffff:", "");
  }

  // validasi IP (IPv4 / IPv6)
  if (!net.isIP(ip)) {
    return null;
  }

  return ip;
}

// ==============================
// DETECT LOCAL / PRIVATE IP
// ==============================
function isLocalIP(ip) {
  if (!ip) return false;

  // IPv4 private ranges
  if (ip.startsWith("10.")) return true;

  if (ip.startsWith("192.168.")) return true;

  if (ip.startsWith("127.")) return true;

  // 172.16.0.0 – 172.31.255.255
  if (ip.startsWith("172.")) {
    const secondOctet = parseInt(ip.split(".")[1], 10);
    if (secondOctet >= 16 && secondOctet <= 31) {
      return true;
    }
  }

  return false;
}

module.exports = {
  normalizeIP,
  isLocalIP,
};

const devices = require("../config/devices");

const deviceMap = new Map();

devices.forEach((d) => {
  deviceMap.set(d.ip, d);
});

function getDeviceByIP(ip) {
  const device = deviceMap.get(ip);

  if (!device) {
    console.warn(`⚠️ Unknown device: ${ip}`);
    return null;
  }

  return device;
}

module.exports = { getDeviceByIP };

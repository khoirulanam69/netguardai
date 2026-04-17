const { cleanupExpired } = require("../services/blockService");

setInterval(
  async () => {
    console.log("🧹 Cleaning expired IP...");

    try {
      let deleted;
      let safetyCounter = 0;

      do {
        deleted = await cleanupExpired();

        safetyCounter++;

        if (safetyCounter > 100) {
          console.warn("⚠️ Cleanup stopped (safety limit reached)");
          break;
        }

        if (deleted > 0) {
          await new Promise((res) => setTimeout(res, 100));
        }
      } while (deleted > 0);

      console.log("✅ Cleanup selesai");
    } catch (err) {
      console.error("❌ Cleanup error:", err);
    }
  },
  24 * 60 * 60 * 1000,
);

require("dotenv").config();

module.exports = {
  telegram: {
    token: process.env.TG_TOKEN,
    chatId: process.env.TG_CHAT_ID,
  },
  apiKey: process.env.API_KEY,
};

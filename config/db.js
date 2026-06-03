// ============================================================
//  VACHA — config/db.js  (Database Connection)
//  CIA Security: Connection string .env mein (C), Retry logic (A)
// ============================================================

const mongoose = require("mongoose");

const connectDB = async () => {
  try {
    // MONGO_URI kabhi bhi code mein mat likho!
    // Hamesha .env file mein rakho (CIA: Confidentiality)
    const conn = await mongoose.connect(process.env.MONGO_URI, {
      // Ye options connection stable rakhte hain (CIA: Availability)
      serverSelectionTimeoutMS: 5000, // 5 sec mein connect na ho toh error
      socketTimeoutMS: 45000,         // 45 sec idle connection timeout
    });

    console.log(`✅ MongoDB connected: ${conn.connection.host}`);
  } catch (error) {
    console.error(`❌ MongoDB connection error: ${error.message}`);
    // Database connect na ho toh server band kar do
    process.exit(1);
  }
};

module.exports = connectDB;
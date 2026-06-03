// ============================================================
//  VACHA — server.js  (Main Entry Point)
//  CIA Security: Helmet (C+I), Rate Limit (A), CORS (C)
// ============================================================

const express  = require("express");
const mongoose = require("mongoose");
const cors     = require("cors");
const helmet   = require("helmet");          // Security headers (CIA: C)
const rateLimit = require("express-rate-limit"); // Brute-force protection (CIA: A)
require("dotenv").config();                  // .env file se secrets load karo

const app = express();

// ──────────────────────────────────────────────────────────
//  1. SECURITY MIDDLEWARE  (CIA: Confidentiality + Availability)
// ──────────────────────────────────────────────────────────

// Helmet: 15+ security headers automatically lagata hai
// Jaise X-Frame-Options, Content-Security-Policy etc.
app.use(helmet());

// CORS: Sirf apni frontend URL ko allow karo
// "*" mat likho production mein — dangerous hai!
app.use(cors({
  origin: process.env.FRONTEND_URL || "http://localhost:3000",
  methods: ["GET", "POST", "PUT", "DELETE"],
  allowedHeaders: ["Content-Type", "Authorization"],
}));

// JSON body parse karo (max 10kb — large payload attack se bachao)
app.use(express.json({ limit: "10kb" }));

// Rate Limiting: Ek IP se zyada requests block karo (CIA: Availability)
// 15 minute mein max 100 requests
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 100,
  message: {
    success: false,
    message: "Bahut zyada requests! 15 minute baad try karo.",
  },
  standardHeaders: true,
  legacyHeaders: false,
});
app.use(limiter);

// Login ke liye aur bhi strict limit (brute force se bachao)
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10, // Sirf 10 login attempts
  message: {
    success: false,
    message: "Zyada login attempts! 15 minute baad try karo.",
  },
});

// ──────────────────────────────────────────────────────────
//  2. DATABASE CONNECTION  (CIA: Availability)
// ──────────────────────────────────────────────────────────
const connectDB = require("./config/db");
connectDB();

// ──────────────────────────────────────────────────────────
//  3. ROUTES  (all API endpoints)
// ──────────────────────────────────────────────────────────
const userRoutes       = require("./routes/userRoutes");
// const activityRoutes   = require("./routes/activityRoutes");
// const disciplineRoutes = require("./routes/disciplineRoutes");
// const penaltyRoutes    = require("./routes/penaltyRoutes");

// loginLimiter sirf /api/users/login pe lagao
app.use("/api/users", loginLimiter, userRoutes);
// app.use("/api/activities",  activityRoutes);
// app.use("/api/disciplines", disciplineRoutes);
// app.use("/api/penalties",   penaltyRoutes);

// Health check route (ye sirf check karta hai server chal raha hai ya nahi)
app.get("/", (req, res) => {
  res.json({ success: true, message: "VACHA server chal raha hai! 💪" });
});

// ──────────────────────────────────────────────────────────
//  4. 404 HANDLER  — unknown route
// ──────────────────────────────────────────────────────────
app.use((req, res) => {
  res.status(404).json({ success: false, message: "Route nahi mila!" });
});

// ──────────────────────────────────────────────────────────
//  5. GLOBAL ERROR HANDLER  (CIA: Availability)
//  — Agar koi bhi error aaye, app crash nahi hogi
// ──────────────────────────────────────────────────────────
app.use((err, req, res, next) => {
  console.error("ERROR:", err.message);

  // Production mein internal error details mat batao (CIA: Confidentiality)
  const statusCode = err.statusCode || 500;
  const message    = process.env.NODE_ENV === "production"
    ? "Kuch galat hua, baad mein try karo."
    : err.message;

  res.status(statusCode).json({ success: false, message });
});

// ──────────────────────────────────────────────────────────
//  6. START SERVER
// ──────────────────────────────────────────────────────────
const PORT = process.env.PORT || 5000;
app.listen(PORT, () => {
  console.log(`✅ Server port ${PORT} pe chal raha hai`);
});
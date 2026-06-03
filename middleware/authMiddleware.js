// ============================================================
//  VACHA — middleware/authMiddleware.js
//  CIA Security: JWT verify (C), Token expiry (A+C)
// ============================================================

const jwt  = require("jsonwebtoken");
const User = require("../models/User");

// ──────────────────────────────────────────────────────────
//  PROTECT MIDDLEWARE
//  Har protected route pe ye lagao
//  Ye check karta hai: "Kya user logged in hai?"
// ──────────────────────────────────────────────────────────
const protect = async (req, res, next) => {
  try {
    let token;

    // Token header mein aata hai: "Authorization: Bearer <token>"
    if (
      req.headers.authorization &&
      req.headers.authorization.startsWith("Bearer")
    ) {
      token = req.headers.authorization.split(" ")[1];
    }

    // Token nahi mila?
    if (!token) {
      return res.status(401).json({
        success: false,
        message: "Pehle login karo! Token nahi hai.",
      });
    }

    // Token verify karo (CIA: Confidentiality)
    // Agar token tampered hai ya expired hai toh error aayega
    const decoded = jwt.verify(token, process.env.JWT_SECRET);

    // Database se fresh user lo (CIA: Integrity)
    // Isse pata chalega user abhi bhi active hai ya nahi
    const user = await User.findById(decoded.id).select("-password");

    if (!user || !user.isActive) {
      return res.status(401).json({
        success: false,
        message: "User nahi mila ya ban ho gaya.",
      });
    }

    // User object request mein daal do taaki agle route use kar sake
    req.user = user;
    next(); // Aage jao

  } catch (error) {
    // JWT expired ya invalid
    if (error.name === "JsonWebTokenError") {
      return res.status(401).json({
        success: false,
        message: "Invalid token! Dobara login karo.",
      });
    }
    if (error.name === "TokenExpiredError") {
      return res.status(401).json({
        success: false,
        message: "Token expire ho gaya! Dobara login karo.",
      });
    }

    res.status(500).json({ success: false, message: "Server error" });
  }
};

module.exports = { protect };
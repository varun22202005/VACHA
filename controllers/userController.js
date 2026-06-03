// ============================================================
//  VACHA — controllers/userController.js
//  CIA Security: Input sanitization (I), JWT (C), bcrypt (C)
// ============================================================

const User = require("../models/User");
const jwt  = require("jsonwebtoken");

// ──────────────────────────────────────────────────────────
//  HELPER: JWT Token banao
// ──────────────────────────────────────────────────────────
const generateToken = (userId) => {
  return jwt.sign(
    { id: userId },
    process.env.JWT_SECRET,
    { expiresIn: process.env.JWT_EXPIRES_IN || "7d" }
  );
};

// ──────────────────────────────────────────────────────────
//  SIGNUP  →  POST /api/users/signup
// ──────────────────────────────────────────────────────────
const signup = async (req, res) => {
  try {
    const { name, email, password } = req.body;

    // 1. Basic validation (CIA: Integrity)
    if (!name || !email || !password) {
      return res.status(400).json({
        success: false,
        message: "Naam, email aur password teenon zaroori hain!",
      });
    }

    if (password.length < 8) {
      return res.status(400).json({
        success: false,
        message: "Password kam se kam 8 characters ka hona chahiye!",
      });
    }

    // 2. Pehle se user hai?
    const existingUser = await User.findOne({ email: email.toLowerCase() });
    if (existingUser) {
      return res.status(400).json({
        success: false,
        message: "Ye email pehle se registered hai!",
      });
    }

    // 3. User banao
    const user = await User.create({ name, email, password });

    // 4. Token banao
    const token = generateToken(user._id);

    // 5. Response bhejo — password kabhi mat bhejo! (CIA: Confidentiality)
    res.status(201).json({
      success: true,
      message: "Account ban gaya! 🎉",
      token,
      user: {
        id:           user._id,
        name:         user.name,
        email:        user.email,
        isSubscriber: user.isSubscriber,
        streak:       user.streak,
        level:        user.level,
      },
    });

  } catch (error) {
    // Error ka poora detail print karo (debug ke liye)
    console.error("SIGNUP ERROR:", error.message);
    console.error("FULL ERROR:", error);

    // Mongoose duplicate key error
    if (error.code === 11000) {
      return res.status(400).json({
        success: false,
        message: "Ye email pehle se registered hai!",
      });
    }

    // Mongoose validation error
    if (error.name === "ValidationError") {
      const messages = Object.values(error.errors).map(e => e.message);
      return res.status(400).json({
        success: false,
        message: messages.join(", "),
      });
    }

    res.status(500).json({
      success: false,
      message: "Server error hua!",
      // Development mein exact error bhi batao
      error: process.env.NODE_ENV === "development" ? error.message : undefined,
    });
  }
};

// ──────────────────────────────────────────────────────────
//  LOGIN  →  POST /api/users/login
// ──────────────────────────────────────────────────────────
const login = async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        success: false,
        message: "Email aur password dono chahiye!",
      });
    }

    // Password bhi select karo (model mein select:false tha)
    const user = await User.findOne({ email: email.toLowerCase() }).select("+password");

    if (!user) {
      // Generic message — attacker ko hint nahi milega (CIA: Confidentiality)
      return res.status(401).json({
        success: false,
        message: "Email ya password galat hai!",
      });
    }

    // Password check karo
    const isMatch = await user.comparePassword(password);
    if (!isMatch) {
      return res.status(401).json({
        success: false,
        message: "Email ya password galat hai!",
      });
    }

    if (!user.isActive) {
      return res.status(403).json({
        success: false,
        message: "Account banned hai. Support se contact karo.",
      });
    }

    const token = generateToken(user._id);

    res.status(200).json({
      success: true,
      message: "Login ho gaye! 💪",
      token,
      user: {
        id:           user._id,
        name:         user.name,
        email:        user.email,
        isSubscriber: user.isSubscriber,
        streak:       user.streak,
        level:        user.level,
        deposit:      user.deposit,
      },
    });

  } catch (error) {
    console.error("LOGIN ERROR:", error.message);
    res.status(500).json({
      success: false,
      message: "Server error hua!",
      error: process.env.NODE_ENV === "development" ? error.message : undefined,
    });
  }
};

// ──────────────────────────────────────────────────────────
//  GET MY PROFILE  →  GET /api/users/me  (protected)
// ──────────────────────────────────────────────────────────
const getMe = async (req, res) => {
  try {
    const user = await User.findById(req.user._id);

    if (!user) {
      return res.status(404).json({
        success: false,
        message: "User nahi mila!",
      });
    }

    res.status(200).json({
      success: true,
      user: {
        id:               user._id,
        name:             user.name,
        email:            user.email,
        bmi:              user.bmi,
        isSubscriber:     user.isSubscriber,
        isNCC:            user.isNCC,
        deposit:          user.deposit,
        depositStartDate: user.depositStartDate,
        streak:           user.streak,
        level:            user.level,
        badges:           user.badges,
        createdAt:        user.createdAt,
      },
    });
  } catch (error) {
    console.error("GETME ERROR:", error.message);
    res.status(500).json({
      success: false,
      message: "Server error hua!",
      error: process.env.NODE_ENV === "development" ? error.message : undefined,
    });
  }
};

module.exports = { signup, login, getMe };
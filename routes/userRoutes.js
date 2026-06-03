// ============================================================
//  VACHA — routes/userRoutes.js
// ============================================================

const express = require("express");
const router  = express.Router();

const { signup, login, getMe } = require("../controllers/userController");
const { protect }              = require("../middleware/authMiddleware");

// Public routes (koi bhi access kar sakta hai)
router.post("/signup", signup);
router.post("/login",  login);

// Protected route (sirf logged-in user)
router.get("/me", protect, getMe);

module.exports = router;
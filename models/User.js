// ============================================================
//  VACHA — models/User.js
//  CIA Security: Password hashing (C+I), Field validation (I)
// ============================================================

const mongoose = require("mongoose");
const bcrypt   = require("bcryptjs");

const UserSchema = new mongoose.Schema(
  {
    // ── Basic Info ──────────────────────────────────────────
    name: {
      type: String,
      required: [true, "Naam zaroori hai"],
      trim: true,
      minlength: [2, "Naam kam se kam 2 letters ka hona chahiye"],
      maxlength: [50, "Naam zyada lamba hai"],
    },

    email: {
      type: String,
      required: [true, "Email zaroori hai"],
      unique: true,
      lowercase: true,
      trim: true,
      match: [
        /^\w+([.-]?\w+)*@\w+([.-]?\w+)*(\.\w{2,3})+$/,
        "Valid email likho",
      ],
    },

    password: {
      type: String,
      required: [true, "Password zaroori hai"],
      minlength: [8, "Password kam se kam 8 characters ka hona chahiye"],
      select: false,
    },

    // ── App-Specific Fields ─────────────────────────────────
    bmi: {
      type: Number,
      min: [10, "BMI valid nahi"],
      max: [60, "BMI valid nahi"],
    },

    isSubscriber: {
      type: Boolean,
      default: false,
    },

    isNCC: {
      type: Boolean,
      default: false,
    },

    // ── Deposit / Payment ───────────────────────────────────
    deposit: {
      type: Number,
      default: 0,
      min: [0, "Deposit negative nahi ho sakta"],
    },

    depositStartDate: {
      type: Date,
    },

    // ── Gamification ────────────────────────────────────────
    streak: {
      type: Number,
      default: 0,
      min: 0,
    },

    level: {
      type: Number,
      default: 1,
      min: 1,
    },

    badges: {
      type: [String],
      default: [],
    },

    // ── Security Fields ─────────────────────────────────────
    passwordResetToken: {
      type: String,
      select: false,
    },

    passwordResetExpires: {
      type: Date,
      select: false,
    },

    isActive: {
      type: Boolean,
      default: true,
    },
  },
  {
    timestamps: true,
  }
);

// ──────────────────────────────────────────────────────────
//  PASSWORD HASHING  (CIA: Confidentiality + Integrity)
//  FIX: async pre-save mein next() nahi chahiye modern Mongoose mein
// ──────────────────────────────────────────────────────────
UserSchema.pre("save", async function () {
  // Sirf tab hash karo jab password change hua ho
  if (!this.isModified("password")) return;
  this.password = await bcrypt.hash(this.password, 12);
});

// ──────────────────────────────────────────────────────────
//  PASSWORD COMPARE METHOD
// ──────────────────────────────────────────────────────────
UserSchema.methods.comparePassword = async function (enteredPassword) {
  return await bcrypt.compare(enteredPassword, this.password);
};

module.exports = mongoose.model("User", UserSchema);
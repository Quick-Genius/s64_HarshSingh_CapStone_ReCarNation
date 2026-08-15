const User = require("../../../model/userModel");

exports.isAdmin = async (req, res, next) => {
  try {
    // Check if user is authenticated and attached to request
    if (!req.user) {
      return res.status(401).json({ message: "Authentication required" });
    }

    // Check if user has admin role
    if (req.user.role !== 'admin') {
      return res.status(403).json({ message: "Access denied. Admin rights required." });
    }

    // User is admin, proceed to next middleware/route handler
    next();
  } catch (error) {
    console.error("Admin middleware error:", error);
    res.status(500).json({ message: "Server error" });
  }
};
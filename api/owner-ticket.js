"use strict";

const { verifySession, createToken } = require("../lib/auth");

module.exports = (req, res) => {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "POST")
    return res.status(405).json({ error: "Method not allowed" });

  const secret = process.env.BARA_SESSION_SECRET;

  if (!secret)
    return res.status(503).json({ error: "Auth not configured" });

  if (!verifySession(req, secret))
    return res.status(401).json({ error: "Owner login required" });

  const ticket = createToken(secret, "owner", 60);

  return res.status(200).json({
    ok: true,
    ticket,
    expiresIn: 60
  });
};

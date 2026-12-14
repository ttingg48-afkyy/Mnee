const { verifySession } = require("../lib/auth");

module.exports = (req, res) => {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "GET")
    return res.status(405).json({ error: "Method not allowed" });

  const secret = process.env.BARA_SESSION_SECRET;

  if (!secret)
    return res.status(503).json({ error: "Session secret not configured" });

  if (!verifySession(req, secret))
    return res.status(401).json({ authenticated: false });

  return res.status(200).json({ authenticated: true });
};

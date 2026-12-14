const crypto = require("crypto");
const { createSession } = require("../lib/auth");

module.exports = (req, res) => {
  res.setHeader("Cache-Control", "no-store");

  if (req.method !== "POST")
    return res.status(405).json({ error: "Method not allowed" });

  const expected = process.env.BARA_OWNER_PASSWORD;
  const secret = process.env.BARA_SESSION_SECRET;
  const supplied = String(req.body?.password || "");

  if (!expected || !secret)
    return res.status(503).json({ error: "Authentication not configured" });

  const a = Buffer.from(supplied);
  const b = Buffer.from(expected);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b))
    return res.status(401).json({ error: "Password salah" });

  const token = createSession(secret);

  res.setHeader("Set-Cookie",
    `bara_owner=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=3600`
  );

  return res.status(200).json({ ok: true });
};

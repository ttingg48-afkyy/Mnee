const crypto = require("crypto");

function sign(payload, secret) {
  return crypto.createHmac("sha256", secret)
    .update(payload).digest("base64url");
}

function createSession(secret) {
  const payload = Buffer.from(JSON.stringify({
    exp: Date.now() + 60 * 60 * 1000
  })).toString("base64url");

  return payload + "." + sign(payload, secret);
}

function verifySession(req, secret) {
  const cookie = req.headers.cookie || "";
  const match = cookie.match(/(?:^|;\s*)bara_owner=([^;]+)/);
  if (!match) return false;

  const parts = match[1].split(".");
  if (parts.length !== 2) return false;

  const expected = sign(parts[0], secret);
  const a = Buffer.from(parts[1]);
  const b = Buffer.from(expected);

  if (a.length !== b.length || !crypto.timingSafeEqual(a, b))
    return false;

  try {
    const data = JSON.parse(Buffer.from(parts[0], "base64url").toString());
    return Number.isFinite(data.exp) && data.exp > Date.now();
  } catch {
    return false;
  }
}

module.exports = { createSession, verifySession };

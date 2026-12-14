"use strict";

const crypto = require("crypto");

function sign(payload, secret) {
  return crypto.createHmac("sha256", secret)
    .update(payload).digest("base64url");
}

function createToken(secret, role = "owner", ttl = 300) {
  const payload = Buffer.from(JSON.stringify({
    role,
    exp: Math.floor(Date.now() / 1000) + ttl
  })).toString("base64url");

  return payload + "." + sign(payload, secret);
}

function verifyToken(token, secret, requiredRole = "owner") {
  if (!token || !secret) return false;

  const parts = token.split(".");
  if (parts.length !== 2) return false;

  const expected = sign(parts[0], secret);
  const a = Buffer.from(parts[1]);
  const b = Buffer.from(expected);

  if (a.length !== b.length ||
      !crypto.timingSafeEqual(a, b)) return false;

  try {
    const data = JSON.parse(
      Buffer.from(parts[0], "base64url").toString()
    );

    return data.role === requiredRole &&
      Number.isFinite(data.exp) &&
      data.exp > Math.floor(Date.now() / 1000);
  } catch {
    return false;
  }
}

function createSession(secret) {
  return createToken(secret, "owner", 3600);
}

function verifySession(req, secret) {
  const cookie = req.headers.cookie || "";
  const match = cookie.match(/(?:^|;\s*)bara_owner=([^;]+)/);

  return !!match && verifyToken(
    match[1], secret, "owner"
  );
}

module.exports = {
  createSession,
  verifySession,
  createToken,
  verifyToken
};
    

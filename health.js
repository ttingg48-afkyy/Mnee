module.exports = (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Type", "application/json");

  res.status(200).json({
    ok: true,
    service: "BARA TERMINAL RELAY",
    status: "API ONLINE",
    connectedAgents: 0,
    connectedBrowsers: 0,
    message: "Health API is running. Relay transport is not connected yet."
  });
};

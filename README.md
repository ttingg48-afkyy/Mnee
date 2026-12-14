# BARA TERMINAL RELAY

WebSocket relay for BARA TERMINAL.

## Requirements
- Node.js 20+
- npm

## Install
npm install

## Run
npm start

## Environment
PORT=8787
BARA_ORIGIN=https://www.baracracker.my.id

## Endpoints
GET  /health
POST /api/register
POST /api/pair
WS   /agent
WS   /browser

Pairing codes expire after 5 minutes.
Pairing state is stored in memory.
Restarting the server resets all active pairings.

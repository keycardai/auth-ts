#!/bin/bash
# Usage: ACCESS_TOKEN=YOUR_TOKEN [PORT=3000] ./fetch.sh

PORT="${PORT:-3000}"

curl -v -H "Authorization: Bearer ${ACCESS_TOKEN:?set ACCESS_TOKEN to a token issued by your Keycard issuer}" "http://localhost:${PORT}/"

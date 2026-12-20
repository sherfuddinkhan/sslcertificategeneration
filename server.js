// server.js
const express = require("express");
const fetch = require("node-fetch");
const bodyParser = require("body-parser");
const jose = require("jose");
const base64url = require("base64url");

const app = express();
app.use(bodyParser.json());
app.use(express.static("build")); // Serve React build files

// --- ACME Endpoints ---
const ACME_NEW_NONCE = "https://acme-staging-v02.api.letsencrypt.org/acme/new-nonce";
const ACME_DIRECTORY = "https://acme-staging-v02.api.letsencrypt.org/directory";

// Temporary in-memory nonce cache
let currentNonce = null;

// --- Utility: Fetch New Replay Nonce ---
async function fetchReplayNonce() {
  const res = await fetch(ACME_NEW_NONCE, { method: "HEAD" });
  const nonce = res.headers.get("Replay-Nonce");
  console.log("Fetched Replay Nonce:", nonce);
  currentNonce = nonce;
  return nonce;
}

// --- Utility: Create JWS (with nonce) ---
async function createJWS(payload, url, accountUrl, privateKey) {
  if (!currentNonce) {
    await fetchReplayNonce();
  }

  const protectedHeader = {
    alg: "RS256",
    nonce: currentNonce,
    url,
    kid: accountUrl,
  };

  const encodedProtected = base64url.encode(JSON.stringify(protectedHeader));
  const encodedPayload = base64url.encode(JSON.stringify(payload));

  // Sign
  const sign = await new jose.SignJWT(payload)
    .setProtectedHeader({ alg: "RS256", nonce: currentNonce, url, kid: accountUrl })
    .sign(privateKey);

  return sign;
}

// --- Endpoint: Get Replay Nonce ---
app.get("/api/get-nonce", async (req, res) => {
  try {
    const nonce = await fetchReplayNonce();
    res.json({ nonce });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: "Failed to fetch nonce" });
  }
});

// --- Endpoint: Create JWS ---
app.post("/api/create-jws", async (req, res) => {
  const { payload, url, accountUrl, privateKeyPem } = req.body;

  try {
    const privateKey = await jose.importPKCS8(privateKeyPem, "RS256");
    const jws = await createJWS(payload, url, accountUrl, privateKey);
    res.json({ jws });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message });
  }
});

// --- Serve React Frontend ---
app.get("*", (req, res) => {
  res.sendFile(__dirname + "/build/index.html");
});

const PORT = process.env.PORT || 3001;
app.listen(PORT, () => console.log(`✅ Server running on http://localhost:${PORT}`));

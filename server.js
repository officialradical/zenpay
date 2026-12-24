const express = require("express");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;
const MOOLRE_URL = "https://api.moolre.com";
const FRONTEND_ORIGINS = new Set([
  "https://zenpay-j052.onrender.com",
  "https://playxghana.com",
  "https://www.playxghana.com"
]);
const otpSessions = new Map();

app.use((req, res, next) => {
  const origin = req.get("Origin");
  if (origin && FRONTEND_ORIGINS.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
  }
  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "GET,POST,OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

// Moolre signs the exact raw callback body. Do not JSON-parse it first.
app.post("/api/moolre/callback", express.raw({ type: "*/*" }), (req, res) => {
  const secret = process.env.MOOLRE_WALLET_SECRET;
  const header = req.get("X-Moolre-Signature") || "";
  const raw = req.body.toString("utf8");
  const parts = Object.fromEntries(
    header.split(",").map(part => part.trim().split("=", 2))
  );
  const timestamp = Number(parts.t);
  if (!secret || !Number.isInteger(timestamp) || !parts.v1 ||
      Math.abs(Date.now() / 1000 - timestamp) > 300) {
    return res.sendStatus(401);
  }
  const expected = crypto.createHmac("sha256", secret)
    .update(timestamp + "." + raw).digest("hex");
  const a = Buffer.from(expected);
  const b = Buffer.from(parts.v1);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.sendStatus(401);
  }
  // A verified callback is acknowledged. Payment status is independently
  // checked against Moolre before the frontend marks a transaction successful.
  console.log("Verified Moolre callback received");
  return res.sendStatus(200);
});

app.use(express.json());

function configReady() {
  return Boolean(
    process.env.MOOLRE_USER &&
    process.env.MOOLRE_PUBKEY &&
    process.env.MOOLRE_ACCOUNT
  );
}

function moolreHeaders() {
  return {
    "Content-Type": "application/json",
    "X-API-USER": process.env.MOOLRE_USER,
    "X-API-PUBKEY": process.env.MOOLRE_PUBKEY
  };
}

async function moolreRequest(path, body) {
  const response = await fetch(MOOLRE_URL + path, {
    method: "POST",
    headers: moolreHeaders(),
    body: JSON.stringify(body)
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(result.message || "Moolre request failed");
    error.status = 502;
    throw error;
  }
  return result;
}

app.get("/", (req, res) => {
  res.json({ service: "ZENPAY API", status: "running" });
});

app.post("/api/payments", async (req, res) => {
  try {
    if (!configReady()) {
      return res.status(503).json({ error: "Moolre credentials are not configured yet." });
    }
    const { amount, payer, channel, description } = req.body || {};
    const value = Number(amount);
    const phone = String(payer || "").replace(/[\s-]/g, "");
    const network = String(channel || "").toUpperCase();
    if (!Number.isFinite(value) || value <= 0 || value > 100000 ||
        !/^0\d{9}$/.test(phone) ||
        !["MTN", "TELECEL", "AT"].includes(network)) {
      return res.status(400).json({ error: "Enter a valid amount, Ghana mobile number and network." });
    }

    const externalref = "ZP_" + crypto.randomUUID();
    const payload = {
      type: 1,
      channel: network,
      currency: "GHS",
      payer: phone,
      amount: value.toFixed(2),
      externalref,
      reference: String(description || "ZENPAY payment").slice(0, 80),
      accountnumber: process.env.MOOLRE_ACCOUNT
    };
    const provider = await moolreRequest("/open/transact/payment", payload);

    if (provider.code === "TP14") {
      otpSessions.set(externalref, payload);
      return res.json({
        status: "otp_required",
        externalref,
        message: "Moolre sent a verification code by SMS."
      });
    }

    if (provider.status !== 1) {
      return res.status(502).json({
        error: provider.message || "Moolre did not accept the payment request."
      });
    }

    return res.json({
      status: "pending",
      externalref,
      message: provider.message || "Payment prompt requested. Ask the customer to approve it on their phone."
    });
  } catch (error) {
    console.error("Payment initiation failed:", error.message);
    res.status(error.status || 500).json({ error: error.message || "Unable to initiate payment." });
  }
});

app.post("/api/payments/:reference/verify", async (req, res) => {
  try {
    if (!configReady()) return res.status(503).json({ error: "Moolre credentials are not configured." });
    const reference = req.params.reference;
    const payload = otpSessions.get(reference);
    const otpcode = String((req.body || {}).otpcode || "").trim();
    if (!payload || !/^\d{4,8}$/.test(otpcode)) {
      return res.status(400).json({ error: "Invalid or expired verification request." });
    }

    const verified = await moolreRequest("/open/transact/payment", {
      ...payload,
      otpcode
    });

    if (verified.status !== 1) {
      return res.status(400).json({ error: verified.message || "Moolre could not verify that code." });
    }

    // Moolre's documented OTP flow requires re-initiating without otpcode
    // after the OTP verification response to send the payment prompt.
    const prompted = await moolreRequest("/open/transact/payment", payload);
    otpSessions.delete(reference);

    if (prompted.status !== 1) {
      return res.status(502).json({ error: prompted.message || "Verification succeeded, but the payment prompt could not be sent." });
    }

    return res.json({
      status: "pending",
      message: "Code verified. Ask the customer to approve the payment prompt on their phone."
    });
  } catch (error) {
    console.error("OTP verification failed:", error.message);
    res.status(error.status || 500).json({ error: error.message || "Unable to verify the code." });
  }
});

app.get("/api/payments/:reference", async (req, res) => {
  try {
    if (!configReady()) return res.status(503).json({ error: "Moolre credentials are not configured." });
    const result = await moolreRequest("/open/transact/status", {
      type: 1,
      idtype: 1,
      id: req.params.reference,
      accountnumber: process.env.MOOLRE_ACCOUNT
    });
    const txstatus = Number(result.data && result.data.txstatus);
    const status = txstatus === 1 ? "paid" : txstatus === 2 ? "failed" : "pending";
    return res.json({
      status,
      externalref: req.params.reference,
      transactionid: result.data && result.data.transactionid || null,
      message: result.message || "Payment status checked."
    });
  } catch (error) {
    console.error("Payment status check failed:", error.message);
    res.status(error.status || 500).json({ error: error.message || "Unable to check payment status." });
  }
});

app.listen(PORT, () => {
  console.log("ZENPAY API listening on port " + PORT);
});

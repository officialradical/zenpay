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
const paymentSessions = new Map();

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
    process.env.MOOLRE_ACCOUNT &&
    process.env.SUPABASE_URL &&
    process.env.SUPABASE_SERVICE_ROLE_KEY
  );
}

async function getAuthenticatedUser(req) {
  const token = String(req.get("Authorization") || "").replace(/^Bearer\s+/i, "").trim();
  if (!token) throw Object.assign(new Error("Please log in again before making a deposit."), { status: 401 });
  const response = await fetch(process.env.SUPABASE_URL.replace(/\/$/, "") + "/auth/v1/user", {
    headers: {
      apikey: process.env.SUPABASE_SERVICE_ROLE_KEY,
      Authorization: "Bearer " + token
    }
  });
  const user = await response.json().catch(() => ({}));
  if (!response.ok || !user.id) {
    throw Object.assign(new Error("Your login session expired. Please log in again."), { status: 401 });
  }
  return user;
}

async function creditCustomerWallet(userId, amount, externalref) {
  const response = await fetch(process.env.SUPABASE_URL.replace(/\/$/, "") + "/rest/v1/rpc/playx_credit_real_wallet", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      apikey: process.env.SUPABASE_SERVICE_ROLE_KEY,
      Authorization: "Bearer " + process.env.SUPABASE_SERVICE_ROLE_KEY
    },
    body: JSON.stringify({
      p_user_id: userId,
      p_amount: amount,
      p_externalref: externalref
    })
  });
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    console.error("Supabase wallet credit failed:", data);
    throw Object.assign(new Error("Payment is confirmed, but wallet credit is pending. Contact support with your payment reference."), { status: 502 });
  }
  const balance = Number(data);
  if (!Number.isFinite(balance) || balance < 0) {
    throw Object.assign(new Error("Supabase returned an invalid wallet balance."), { status: 502 });
  }
  return balance;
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
      return res.status(503).json({ error: "Payment service configuration is incomplete." });
    }
    const user = await getAuthenticatedUser(req);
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
    paymentSessions.set(externalref, { userId: user.id, amount: value });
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
    if (!configReady()) return res.status(503).json({ error: "Payment service configuration is incomplete." });
    const user = await getAuthenticatedUser(req);
    const reference = req.params.reference;
    const payment = paymentSessions.get(reference);
    if (!payment || payment.userId !== user.id) {
      return res.status(404).json({ error: "Payment session not found. If you were charged, contact support with reference " + reference });
    }

    const result = await moolreRequest("/open/transact/status", {
      type: 1,
      idtype: 1,
      id: reference,
      accountnumber: process.env.MOOLRE_ACCOUNT
    });
    const txstatus = Number(result.data && result.data.txstatus);
    const status = txstatus === 1 ? "paid" : txstatus === 2 ? "failed" : "pending";

    let balance = null;
    if (status === "paid") {
      balance = await creditCustomerWallet(payment.userId, payment.amount, reference);
      paymentSessions.delete(reference);
    }

    return res.json({
      status,
      amount: payment.amount,
      balance,
      externalref: reference,
      transactionid: result.data && result.data.transactionid || null,
      message: result.message || "Payment status checked."
    });
  } catch (error) {
    console.error("Payment status check failed:", error.message);
    res.status(error.status || 500).json({ error: error.message || "Unable to check payment status." });
  }
});


async function applyGameSettlement(userId, stake, payout, requestId, operationKey) {
  const base = process.env.SUPABASE_URL.replace(/\\/$/, "") + "/rest/v1/rpc/playx_settle_real_game";
  const response = await fetch(base, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      apikey: process.env.SUPABASE_SERVICE_ROLE_KEY,
      Authorization: "Bearer " + process.env.SUPABASE_SERVICE_ROLE_KEY
    },
    body: JSON.stringify({
      p_user_id: userId,
      p_stake: stake,
      p_payout: payout,
      p_debit_reference: "PGD_" + operationKey,
      p_credit_reference: "PGC_" + operationKey
    })
  });
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    const message = data && data.message || "Wallet settlement failed.";
    throw Object.assign(new Error(message), { status: 400 });
  }
  const balance = Number(data);
  if (!Number.isFinite(balance) || balance < 0) {
    throw Object.assign(new Error("Invalid wallet balance returned."), { status: 502 });
  }
  return balance;
}

// Game settlement is separate from all existing Moolre payment routes.
app.post("/api/games/play", async (req, res) => {
  try {
    if (!process.env.SUPABASE_URL || !process.env.SUPABASE_SERVICE_ROLE_KEY) {
      return res.status(503).json({ error: "Game wallet service is not configured." });
    }
    const user = await getAuthenticatedUser(req);
    const body = req.body || {};
    const game = String(body.game || "");
    const choice = String(body.choice || "").toUpperCase();
    const stake = Number(body.stake);
    const requestId = String(body.requestId || "");
    if (!["spin", "dice", "coin", "number", "penalty"].includes(game) ||
        !Number.isFinite(stake) || stake < 5 || stake > 10000 ||
        !/^[0-9a-f-]{36}$/i.test(requestId)) {
      return res.status(400).json({ error: "Invalid game, stake or request reference." });
    }

    const allowed = {
      spin: ["UP", "DOWN"],
      dice: ["1", "2", "3", "4", "5", "6"],
      coin: ["HEADS", "TAILS"],
      number: ["1", "2", "3", "4", "5", "6", "7", "8", "9", "10"],
      penalty: ["LEFT", "CENTRE", "RIGHT"]
    };
    if (!allowed[game].includes(choice)) {
      return res.status(400).json({ error: "Invalid game selection." });
    }

    // Deterministic per-user request result makes retries idempotent.
    const secret = process.env.GAME_RESULT_SECRET || process.env.SUPABASE_SERVICE_ROLE_KEY;
    const digest = crypto.createHmac("sha256", secret)
      .update(user.id + ":" + requestId + ":" + game)
      .digest();
    const roll = digest.readUInt32BE(0) / 0x100000000;

    let outcome, won;
    if (game === "spin") {
      outcome = roll < 1/3 ? "UP" : roll < 2/3 ? "MIDDLE" : "DOWN";
      won = outcome === choice;
    } else if (game === "dice") {
      outcome = String(1 + Math.floor(roll * 6));
      won = outcome === choice;
    } else if (game === "coin") {
      outcome = roll < 0.5 ? "HEADS" : "TAILS";
      won = outcome === choice;
    } else if (game === "number") {
      outcome = String(1 + Math.floor(roll * 10));
      won = outcome === choice;
    } else {
      const keeper = ["LEFT", "CENTRE", "RIGHT"][Math.floor(roll * 3)];
      outcome = keeper;
      won = choice !== keeper;
    }

    const payout = won ? Number((stake * 2).toFixed(2)) : 0;
    const operationKey = crypto.createHash("sha256")
      .update(user.id + ":" + game + ":" + choice + ":" + stake.toFixed(2) + ":" + requestId)
      .digest("hex").slice(0, 48);
    const balance = await applyGameSettlement(user.id, stake, payout, requestId, operationKey);
    return res.json({ game, outcome, won, stake, payout, balance, requestId });
  } catch (error) {
    console.error("Game settlement failed:", error.message);
    return res.status(error.status || 500).json({ error: error.message || "Game could not be settled." });
  }
});

app.listen(PORT, () => {
  console.log("ZENPAY API listening on port " + PORT);
});

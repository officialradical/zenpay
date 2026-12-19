
const express = require("express");
const crypto = require("crypto");

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 3000;
const BASE_URL = "https://api.moolre.com";

function checkConfig() {
  return (
    process.env.MOOLRE_USER &&
    process.env.MOOLRE_PUBKEY &&
    process.env.MOOLRE_ACCOUNT
  );
}

app.get("/", (req, res) => {
  res.json({ service: "ZENPAY API", status: "running" });
});

app.post("/api/payments", async (req, res) => {
  try {
    if (!checkConfig()) {
      return res.status(503).json({
        error: "Payment service is not configured"
      });
    }

    const { amount, payer, channel, description } = req.body;

    const value = Number(amount);
    const phone = String(payer || "").replace(/\s/g, "");
    const allowed = ["MTN", "TELECEL", "AT"];

    if (!Number.isFinite(value) || value <= 0 ||
        !/^\d{10}$/.test(phone) ||
        !allowed.includes(channel)) {
      return res.status(400).json({
        error: "Invalid amount, phone number or network"
      });
    }

    const externalref = "ZP_" + crypto.randomUUID();

    const response = await fetch(
      BASE_URL + "/open/transact/payment",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-API-USER": process.env.MOOLRE_USER,
          "X-API-PUBKEY": process.env.MOOLRE_PUBKEY,
          "Idempotency-Key": externalref
        },
        body: JSON.stringify({
          type: 1,
          channel,
          currency: "GHS",
          payer: phone,
          amount: value.toFixed(2),
          externalref,
          reference: description || "ZENPAY payment",
          accountnumber: process.env.MOOLRE_ACCOUNT
        })
      }
    );

    const result = await response.json();

    console.log("Moolre request:", result.code,
      result.meta?.requestid);

    return res.status(response.ok ? 200 : 502).json({
      externalref,
      provider: result
    });

  } catch (error) {
    console.error("Payment error:", error.message);
    return res.status(500).json({
      error: "Unable to initiate payment"
    });
  }
});

// Callback placeholder: payments are NOT marked successful here.
// Signature verification and persistent transaction storage
// must be implemented before accepting real payments.
app.post("/api/moolre/callback", (req, res) => {
  console.log("Moolre callback received");
  return res.status(501).json({
    message: "Callback verification not configured"
  });
});

app.listen(PORT, () => {
  console.log("ZENPAY API running on port " + PORT);
});

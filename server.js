
const express = require("express");
const crypto = require("crypto");
const { Pool } = require("pg");
const app = express();
// Verify Moolre callback signature
const FRONTEND_ORIGINS = [
  "https://zenpay-j052.onrender.com",
  "https://officialradical.github.io",
  "https://playxghana.com",
  "https://www.playxghana.com"
];


app.use((req, res, next) => {
  const origin = req.headers.origin;

  if (FRONTEND_ORIGINS.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
  }

  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");

  if (req.method === "OPTIONS") {
    return res.sendStatus(204);
  }

  next();
});
app.use(express.json({
  limit: "100kb",
  verify: (req, res, buf) => {
    if (req.originalUrl === "/api/moolre/callback") {
      req.rawBody = buf.toString("utf8");
    }
  }
}));
const PORT = process.env.PORT || 3000;
const BASE_URL = "https://api.moolre.com";
const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_SERVICE_ROLE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: { rejectUnauthorized: false }
});

// Verify Moolre callback signature using the raw request body.
function verifyMoolreSignature(rawBody, header) {
  const secret = process.env.MOOLRE_WALLET_SECRET;
  if (!secret || !header) return false;

  const parts = {};
  for (const item of header.split(",")) {
    const [key, ...rest] = item.trim().split("=");
    if (key && rest.length) parts[key] = rest.join("=");
  }

  const timestamp = Number(parts.t);
  const signature = parts.v1;

  if (!Number.isInteger(timestamp) || !signature) return false;
  if (!/^[a-f0-9]{64}$/i.test(signature)) return false;

  if (Math.abs(Date.now() / 1000 - timestamp) > 300) {
    return false;
  }

  const expected = crypto
    .createHmac("sha256", secret)
    .update(timestamp + "." + rawBody)
    .digest("hex");

  const a = Buffer.from(expected, "hex");
  const b = Buffer.from(signature, "hex");

  return a.length === b.length && crypto.timingSafeEqual(a, b);
}


async function verifyPlayxCustomer(req) {
  const auth = req.get("Authorization") || "";
  const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";
  if (!token || !SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
    throw new Error("Customer login or wallet connection is unavailable.");
  }
  const response = await fetch(SUPABASE_URL + "/auth/v1/user", {
    headers: { apikey: SUPABASE_SERVICE_ROLE_KEY, Authorization: "Bearer " + token }
  });
  if (!response.ok) throw new Error("Please log in again before making a deposit.");
  const user = await response.json();
  if (!user || !user.id) throw new Error("Could not verify the signed-in customer.");
  return user.id;
}

async function creditPlayxRealWallet(userId, amount, externalref) {
  if (!SUPABASE_URL || !SUPABASE_SERVICE_ROLE_KEY) {
    throw new Error("PLAYX wallet credit is not configured.");
  }
  const response = await fetch(SUPABASE_URL + "/rest/v1/rpc/playx_credit_real_wallet", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      apikey: SUPABASE_SERVICE_ROLE_KEY,
      Authorization: "Bearer " + SUPABASE_SERVICE_ROLE_KEY
    },
    body: JSON.stringify({ p_user_id: userId, p_amount: Number(amount), p_externalref: externalref })
  });
  const body = await response.text();
  if (!response.ok) {
    console.error("PLAYX wallet credit failed:", response.status, body);
    throw new Error("Payment credit failed; callback will be retried.");
  }
  return Number(body);
}

function checkPaymentConfig() {
  return (
    process.env.MOOLRE_USER &&
    process.env.MOOLRE_PUBKEY &&
    process.env.MOOLRE_ACCOUNT
  );
}

function toCents(value) {
  const number = Number(value);
  if (!Number.isFinite(number)) return null;
  return Math.round(number * 100);
}

// Create database tables.
async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS payments (
      externalref TEXT PRIMARY KEY,
      user_id UUID,
      amount NUMERIC(12,2) NOT NULL,
      payer TEXT NOT NULL,
      channel TEXT NOT NULL,
      description TEXT,
      status TEXT NOT NULL DEFAULT 'pending',
      transactionid TEXT,
      failure_reason TEXT,
      provider_response JSONB,
      callback_data JSONB,
      created_at TIMESTAMPTZ DEFAULT NOW(),
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);

    await pool.query(`ALTER TABLE payments ADD COLUMN IF NOT EXISTS user_id UUID`);

  await pool.query(`
    CREATE TABLE IF NOT EXISTS payment_otp_sessions (
      externalref TEXT PRIMARY KEY
        REFERENCES payments(externalref) ON DELETE CASCADE,
      attempts INTEGER NOT NULL DEFAULT 0,
      locked BOOLEAN NOT NULL DEFAULT FALSE,
      verified BOOLEAN NOT NULL DEFAULT FALSE,
      updated_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS payment_links (
      id TEXT PRIMARY KEY,
      description TEXT NOT NULL,
      amount NUMERIC(12,2) NOT NULL,
      status TEXT NOT NULL DEFAULT 'active',
      created_at TIMESTAMPTZ DEFAULT NOW()
    )
  `);
  console.log("ZENPAY database ready");
}

app.get("/", (req, res) => {
  res.json({
    service: "ZENPAY API",
    status: "running"
  });
});

// Create a customer payment link.
app.post("/api/payment-links", async (req, res) => {
  try {
    const { description, amount } = req.body || {};
    const value = Number(amount);

    if (
      !description ||
      !Number.isFinite(value) ||
      value <= 0 ||
      value > 1000000
    ) {
      return res.status(400).json({
        error: "Invalid description or amount"
      });
    }

    const id = "ZPL_" + crypto.randomUUID();

    await pool.query(
      `INSERT INTO payment_links
       (id, description, amount)
       VALUES ($1, $2, $3)`,
      [id, description.trim().slice(0, 150), value.toFixed(2)]
    );

    res.status(201).json({
      id,
      description: description.trim(),
      amount: value.toFixed(2),
      checkout_url: FRONTEND_ORIGIN + "/?pay=" + encodeURIComponent(id)
    });

  } catch (error) {
    console.error("Payment link error:", error.message);
    res.status(500).json({
      error: "Unable to create payment link"
    });
  }
});

// Retrieve a customer payment link.
app.get("/api/payment-links/:id", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT id, description, amount, status, created_at
       FROM payment_links
       WHERE id = $1`,
      [req.params.id]
    );

    if (!result.rowCount || result.rows[0].status !== "active") {
      return res.status(404).json({
        error: "Payment link not found"
      });
    }

    res.json(result.rows[0]);

  } catch (error) {
    console.error("Link lookup error:", error.message);
    res.status(500).json({
      error: "Unable to retrieve payment link"
    });
  }
});

// Initiate a Moolre payment.
app.post("/api/payments", async (req, res) => {
  try {
    if (!checkPaymentConfig()) {
      return res.status(503).json({
        error: "Payment service is not configured"
      });
    }

    const userId = await verifyPlayxCustomer(req);
    const { amount, payer, channel, description } = req.body || {};

    const value = Number(amount);
    const phone = String(payer || "").replace(/\s/g, "");
    const allowed = ["MTN", "TELECEL", "AT"];

    if (
      !Number.isFinite(value) ||
      value <= 0 ||
      value > 1000000 ||
      !/^\d{10}$/.test(phone) ||
      !allowed.includes(channel)
    ) {
      return res.status(400).json({
        error: "Invalid amount, phone number or network"
      });
    }

    const externalref = "ZP_" + crypto.randomUUID();
    const reference = String(description || "ZENPAY payment").slice(0, 150);

    // Save pending payment BEFORE contacting Moolre.
    await pool.query(
      `INSERT INTO payments
       (externalref, user_id, amount, payer, channel, description)
       VALUES ($1, $2, $3, $4, $5, $6)`,
      [externalref, userId, value.toFixed(2), phone, channel, reference]
    );

    let response;
    let result;

    try {
      response = await fetch(
        BASE_URL + "/open/transact/payment",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-API-USER": process.env.MOOLRE_USER,
            "X-API-PUBKEY": process.env.MOOLRE_PUBKEY,
            
          },
          body: JSON.stringify({
            type: 1,
            channel,
            currency: "GHS",
            payer: phone,
            amount: value.toFixed(2),
            externalref,
            reference,
            accountnumber: process.env.MOOLRE_ACCOUNT
          })
        }
      );

      result = await response.json();
    } catch (error) {
      console.error("Moolre connection error:", error.message);

      // Leave pending: the provider may have received the request.
      return res.status(502).json({
        externalref,
        status: "pending",
        message: "Payment response is being checked"
      });
    }

    await pool.query(
      `UPDATE payments
       SET provider_response = $1::jsonb, updated_at = NOW()
       WHERE externalref = $2`,
      [JSON.stringify(result), externalref]
    );

    if (result.code === "TP14") {
  return res.json({
    externalref,
    status: "otp_required",
    message: "Enter the SMS verification code sent to your phone."
  });
}

if (result.code === "TR099") {
  return res.json({
    externalref,
    status: "pending",
    message: "Approve the payment prompt on your phone."
  });
}

if (result.code === "TP18") {
  return res.json({
    externalref,
    status: "pending",
    message: "Payment is being checked. Please wait."
  });
}

return res.status(response.ok ? 200 : 502).json({
  externalref,
  status: "pending",
  provider: result
});

  } catch (error) {
    console.error("Payment error:", error.message);
    return res.status(500).json({
      error: "Unable to initiate payment"
    });
  }
});


    // Verify customer's Moolre SMS code with a five-attempt limit.
app.post("/api/payments/:externalref/verify", async (req, res) => {
  try {
    if (!checkPaymentConfig()) {
      return res.status(503).json({
        error: "Payment service is not configured"
      });
    }

    const externalref = req.params.externalref;
    const otpcode = String(req.body?.otpcode || "").trim();

    if (!/^\d{4,8}$/.test(otpcode)) {
      return res.status(400).json({
        error: "Enter a valid SMS verification code"
      });
    }

    const saved = await pool.query(
      `SELECT externalref, amount, payer, channel,
              description, status, provider_response
       FROM payments
       WHERE externalref = $1`,
      [externalref]
    );

    if (saved.rowCount === 0) {
      return res.status(404).json({
        error: "Payment reference not found"
      });
    }

    const payment = saved.rows[0];

    if (payment.status !== "pending") {
      return res.status(409).json({
        error: "This payment is no longer pending"
      });
    }

    if (
  !["TP14", "TP15"].includes(payment.provider_response?.code)
) {
  return res.status(409).json({
    error: "This payment is not waiting for SMS verification"
  });
}

    // Reserve an attempt safely in the database.
    const attempt = await pool.query(
      `INSERT INTO payment_otp_sessions
         (externalref, attempts)
       VALUES ($1, 1)
       ON CONFLICT (externalref)
       DO UPDATE SET
         attempts = payment_otp_sessions.attempts + 1,
         updated_at = NOW()
       WHERE payment_otp_sessions.locked = FALSE
         AND payment_otp_sessions.verified = FALSE
         AND payment_otp_sessions.attempts < 5
       RETURNING attempts`,
      [externalref]
    );

    if (attempt.rowCount === 0) {
      const session = await pool.query(
        `SELECT locked, verified, attempts
         FROM payment_otp_sessions
         WHERE externalref = $1`,
        [externalref]
      );

      if (session.rows[0]?.verified) {
        return res.status(409).json({
          error: "This phone has already been verified"
        });
      }

      return res.status(429).json({
        error: "Too many verification attempts. Please contact support."
      });
    }

    const headers = {
      "Content-Type": "application/json",
      "X-API-USER": process.env.MOOLRE_USER,
      "X-API-PUBKEY": process.env.MOOLRE_PUBKEY
    };

    const paymentBody = {
      type: 1,
      channel: payment.channel,
      currency: "GHS",
      payer: payment.payer,
      amount: Number(payment.amount).toFixed(2),
      externalref: payment.externalref,
      reference: payment.description,
      accountnumber: process.env.MOOLRE_ACCOUNT
    };

    let verifyResponse;
    let verifyResult;

    try {
      verifyResponse = await fetch(
        BASE_URL + "/open/transact/payment",
        {
          method: "POST",
          headers,
          body: JSON.stringify({
            ...paymentBody,
            otpcode
          })
        }
      );

      verifyResult = await verifyResponse.json();
    } catch (error) {
      return res.status(502).json({
        status: "pending",
        message: "Verification response is being checked. Do not submit another code."
      });
    }

    

    if (verifyResult.code !== "TP17") {
      await pool.query(
        `UPDATE payment_otp_sessions
         SET locked = CASE
               WHEN attempts >= 5 OR $2 = 'OTP429' THEN TRUE
               ELSE locked
             END,
             updated_at = NOW()
         WHERE externalref = $1`,
        [externalref, verifyResult.code]
      );

      if (verifyResult.code === "TP15") {
        return res.status(400).json({
          error: "The SMS code is incorrect or expired.",
          attemptsRemaining: Math.max(0, 5 - attempt.rows[0].attempts)
        });
      }

      if (verifyResult.code === "OTP429") {
        return res.status(429).json({
          error: "Too many OTP attempts. Please contact support."
        });
      }

      return res.status(400).json({
        error: verifyResult.message || "Phone verification could not be completed.",
        code: verifyResult.code
      });
    }

    // TP17 means phone verified, not payment completed.
    // Mark verified before the final request to prevent duplicate prompts.
    await pool.query(
      `UPDATE payment_otp_sessions
       SET verified = TRUE, updated_at = NOW()
       WHERE externalref = $1`,
      [externalref]
    );

    let promptResponse;
    let promptResult;

    try {
      promptResponse = await fetch(
        BASE_URL + "/open/transact/payment",
        {
          method: "POST",
          headers: {
            ...headers,
            "Idempotency-Key": externalref
          },
          body: JSON.stringify(paymentBody)
        }
      );

      promptResult = await promptResponse.json();
    } catch (error) {
      return res.json({
        externalref,
        status: "pending",
        message: "Payment response is being checked. Please wait."
      });
    }

    await pool.query(
      `UPDATE payments
       SET provider_response = $1::jsonb,
           updated_at = NOW()
       WHERE externalref = $2`,
      [JSON.stringify(promptResult), externalref]
    );

    if (
      promptResult.code === "TR099" ||
      promptResult.code === "TP18"
    ) {
      return res.json({
        externalref,
        status: "pending",
        message: promptResult.code === "TR099"
          ? "Approve the payment prompt on your phone."
          : "Payment is being checked. Please wait."
      });
    }

    return res.status(502).json({
      externalref,
      status: "pending",
      message: promptResult.message ||
        "Payment response is being checked.",
      code: promptResult.code
    });

  } catch (error) {
    console.error("OTP verification error:", error.message);
    return res.status(500).json({
      error: "Unable to verify the payment code"
    });
  }
});

// Moolre callback: raw body is required for signature verification.
app.post(
  "/api/moolre/callback",
  express.raw({ type: "application/json", limit: "1mb" }),
  async (req, res) => {
    const raw = req.rawBody || "";

    try {
      if (!verifyMoolreSignature(
        raw,
        req.get("X-Moolre-Signature")
      )) {
        return res.status(401).json({
          error: "Invalid Moolre signature"
        });
      }

      const event = JSON.parse(raw);

      if (event.event === "webhook.test") {
        return res.sendStatus(200);
      }

      const data = event.data || {};
      const externalref = data.externalref;
      const eventId =
        event.event_id || req.get("X-Moolre-Event-Id");

      if (
        !eventId ||
        !externalref ||
        !["payment.succeeded", "payment.failed"].includes(event.event)
      ) {
        return res.status(400).json({
          error: "Invalid payment callback"
        });
      }

      const client = await pool.connect();

      try {
        await client.query("BEGIN");

        const payment = await client.query(
          `SELECT * FROM payments
           WHERE externalref = $1 FOR UPDATE`,
          [externalref]
        );

        if (payment.rowCount === 0) {
          await client.query("ROLLBACK");
          return res.status(404).json({
            error: "Payment reference not found"
          });
        }

        const saved = payment.rows[0];

        const inserted = await client.query(
          `INSERT INTO moolre_events
           (event_id, event_type, externalref, payload)
           VALUES ($1, $2, $3, $4::jsonb)
           ON CONFLICT (event_id) DO NOTHING
           RETURNING event_id`,
          [
            eventId,
            event.event,
            externalref,
            JSON.stringify(event)
          ]
        );

        if (inserted.rowCount === 0) {
          await client.query("COMMIT");
          return res.sendStatus(200);
        }

        // Check that this callback belongs to our wallet.
        if (
          data.accountnumber &&
          data.accountnumber !== process.env.MOOLRE_ACCOUNT
        ) {
          await client.query("ROLLBACK");
          return res.status(400).json({
            error: "Payment account mismatch"
          });
        }

        if (event.event === "payment.succeeded") {
          if (
            Number(event.status) !== 1 ||
            event.code !== "P01" ||
            Number(data.txstatus) !== 1 ||
            toCents(data.amount) !== toCents(saved.amount) ||
            !data.transactionid
          ) {
            await client.query("ROLLBACK");
            return res.status(400).json({
              error: "Payment confirmation validation failed"
            });
          }

          if (saved.status === "pending") {
            if (!saved.user_id) throw new Error("Payment is not linked to a PLAYX customer.");
            // Idempotent wallet credit keyed by the unique ZENPAY reference.
            await creditPlayxRealWallet(saved.user_id, saved.amount, externalref);
            await client.query(
              `UPDATE payments SET
                status = 'paid',
                transactionid = $1,
                callback_data = $2::jsonb,
                updated_at = NOW()
               WHERE externalref = $3`,
              [
                String(data.transactionid),
                JSON.stringify(event),
                externalref
              ]
            );
          }

        } else if (event.event === "payment.failed") {
          if (
            Number(event.status) !== 0 ||
            event.code !== "P02" ||
            Number(data.txstatus) !== 2
          ) {
            await client.query("ROLLBACK");
            return res.status(400).json({
              error: "Failed payment validation failed"
            });
          }

          if (saved.status === "pending") {
            await client.query(
              `UPDATE payments SET
                status = 'failed',
                failure_reason = $1,
                callback_data = $2::jsonb,
                updated_at = NOW()
               WHERE externalref = $3`,
              [
                String(data.reason || "Payment failed"),
                JSON.stringify(event),
                externalref
              ]
            );
          }
        }

        await client.query("COMMIT");
        return res.sendStatus(200);

      } catch (error) {
        await client.query("ROLLBACK");
        throw error;
      } finally {
        client.release();
      }

    } catch (error) {
      console.error("Callback error:", error.message);
      return res.status(500).json({
        error: "Callback processing failed"
      });
    }
  }
);

// Check payment status from your website.
app.get("/api/payments/:externalref", async (req, res) => {
  try {
    const result = await pool.query(
      `SELECT externalref, amount, status,
              transactionid, failure_reason, created_at, updated_at
       FROM payments
       WHERE externalref = $1`,
      [req.params.externalref]
    );

    if (result.rowCount === 0) {
      return res.status(404).json({
        error: "Payment not found"
      });
    }

    return res.json(result.rows[0]);


  } catch (error) {
    console.error("Status error:", error.message);
    return res.status(500).json({
      error: "Unable to check payment"
    });
  }
});

        

async function start() {
  try {
    if (!process.env.DATABASE_URL) {
      throw new Error("DATABASE_URL is missing");
    }

    await initDatabase();

    app.listen(PORT, () => {
      console.log("ZENPAY API running on port " + PORT);
    });
  } catch (error) {
    console.error("Startup failed:", error.message);
    process.exit(1);
  }
}

start();

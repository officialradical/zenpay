
const express = require("express");
const crypto = require("crypto");
const { Pool } = require("pg");

// Verify Moolre callback signature

const app = express();
const FRONTEND_ORIGIN = "https://zenpay-j052.onrender.com";

app.use((req, res, next) => {
  const origin = req.headers.origin;

  if (origin === FRONTEND_ORIGIN) {
    res.setHeader("Access-Control-Allow-Origin", origin);
  }

  res.setHeader("Vary", "Origin");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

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

  await pool.query(`
    CREATE TABLE IF NOT EXISTS moolre_events (
      event_id TEXT PRIMARY KEY,
      event_type TEXT,
      externalref TEXT,
      payload JSONB NOT NULL,
      received_at TIMESTAMPTZ DEFAULT NOW()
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
       (externalref, amount, payer, channel, description)
       VALUES ($1, $2, $3, $4, $5)`,
      [externalref, value.toFixed(2), phone, channel, reference]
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
            "Idempotency-Key": externalref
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

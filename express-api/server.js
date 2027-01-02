import express from "express";
import helmet from "helmet";
import { rateLimit } from "express-rate-limit";
import pg from "pg";
import crypto from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const app = express();
const PORT = Number(process.env.PORT || 10000);
const FRONTEND_ORIGINS = (process.env.FRONTEND_ORIGIN || "https://claytons-express-furniture-assembly.onrender.com")
  .split(",").map((item) => item.trim()).filter(Boolean);
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "";
const SESSION_SECRET = process.env.SESSION_SECRET || "";
const COOKIE_NAME = "ce_owner_session";
const SESSION_HOURS = 10;

if (!process.env.DATABASE_URL) {
  console.error("DATABASE_URL is required. Configure it in the Render service environment.");
  process.exit(1);
}

const { Pool } = pg;
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 5,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000,
  ssl: process.env.PGSSLMODE === "require" ? { rejectUnauthorized: false } : undefined
});

app.disable("x-powered-by");
app.set("trust proxy", 1);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "'unsafe-inline'"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com", "data:"],
      imgSrc: ["'self'", "data:"],
      connectSrc: ["'self'"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"],
      upgradeInsecureRequests: []
    }
  },
  crossOriginEmbedderPolicy: false
}));

app.use((req, res, next) => {
  const origin = req.headers.origin;
  if (origin && FRONTEND_ORIGINS.includes(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,PATCH,OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  }
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

app.use(express.json({ limit: "25kb" }));

const requestLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "Too many quote requests from this connection. Please call us instead." }
});
const reviewLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "Too many feedback submissions from this connection. Please try again later." }
});
const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 8,
  standardHeaders: "draft-8",
  legacyHeaders: false,
  message: { error: "Too many sign-in attempts. Please try again later." }
});

const PACKAGES = {
  one: { name: "Single-Room Setup", price: "$475" },
  two: { name: "Two-Room Setup", price: "$875" },
  three: { name: "Three-Room Setup", price: "$1,750" },
  house: { name: "Whole-Home Setup", price: "$3,000" }
};
const STATUSES = ["new", "reviewing", "quoted", "scheduled", "completed", "cancelled"];
const PAYMENT_STATUSES = ["unpaid", "pending", "paid", "refunded"];
const SERVICE_COUNTIES = new Set([
  "Baltimore County", "Baltimore City", "Howard County", "Carroll County",
  "Anne Arundel County", "Harford County", "Montgomery County", "Prince George's County",
  "Frederick County", "Kent County", "Queen Anne's County", "Cecil County"
]);
const LAUNCH_DATE = "2027-04-03";

function clean(value, max = 500) {
  return String(value ?? "").trim().slice(0, max);
}
function safeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && left.length > 0 && crypto.timingSafeEqual(left, right);
}
function signPayload(payload) {
  return crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest("base64url");
}
function createSession() {
  const payload = Buffer.from(JSON.stringify({
    exp: Date.now() + SESSION_HOURS * 60 * 60 * 1000,
    nonce: crypto.randomBytes(16).toString("hex")
  })).toString("base64url");
  return payload + "." + signPayload(payload);
}
function readCookie(req, name) {
  const header = req.headers.cookie || "";
  for (const part of header.split(";")) {
    const [key, ...value] = part.trim().split("=");
    if (key === name) return value.join("=");
  }
  return "";
}
function validSessionToken(token) {
  if (!token || !ADMIN_PASSWORD || !SESSION_SECRET) return false;
  const parts = String(token).split(".");
  if (parts.length !== 2) return false;
  const [payload, signature] = parts;
  if (!safeEqual(signPayload(payload), signature)) return false;
  try {
    const data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
    return Number(data.exp) > Date.now();
  } catch {
    return false;
  }
}
function isOwner(req) {
  const cookieToken = readCookie(req, COOKIE_NAME);
  const authorization = String(req.headers.authorization || "");
  const bearerToken = authorization.startsWith("Bearer ") ? authorization.slice(7).trim() : "";
  // Accept either the secure same-origin cookie or the short-lived dashboard
  // bearer token. The latter is used as a fallback on browsers that don't retain cookies.
  return validSessionToken(cookieToken) || validSessionToken(bearerToken);
}
function requireOwner(req, res, next) {
  if (!ADMIN_PASSWORD || !SESSION_SECRET) {
    return res.status(503).json({ error: "Owner access is not configured. Add ADMIN_PASSWORD and SESSION_SECRET in Render." });
  }
  if (!isOwner(req)) return res.status(401).json({ error: "Please sign in to continue." });
  next();
}
function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}
function validDate(value) {
  if (!value) return null;
  if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return null;
  const date = new Date(value + "T12:00:00Z");
  return Number.isNaN(date.getTime()) || date.toISOString().slice(0, 10) !== value ? null : value;
}

async function initializeDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS quote_requests (
      id BIGSERIAL PRIMARY KEY,
      request_number TEXT UNIQUE,
      customer_name VARCHAR(140) NOT NULL,
      phone VARCHAR(50) NOT NULL,
      email VARCHAR(254) NOT NULL,
      package_code VARCHAR(20) NOT NULL,
      package_name VARCHAR(80) NOT NULL,
      package_price VARCHAR(30) NOT NULL,
      request_type VARCHAR(20) NOT NULL DEFAULT 'quote',
      payment_status VARCHAR(20) NOT NULL DEFAULT 'unpaid',
      paid_at TIMESTAMPTZ,
      payment_reference VARCHAR(120),
      project_address VARCHAR(255) NOT NULL,
      city VARCHAR(120) NOT NULL,
      service_county VARCHAR(80),
      zip_code VARCHAR(10) NOT NULL,
      preferred_service_date DATE,
      preferred_service_time VARCHAR(40),
      rooms_and_furniture TEXT NOT NULL,
      terms_accepted BOOLEAN NOT NULL DEFAULT FALSE,
      terms_accepted_at TIMESTAMPTZ,
      terms_version VARCHAR(30),
      status VARCHAR(20) NOT NULL DEFAULT 'new',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query("ALTER TABLE quote_requests ADD COLUMN IF NOT EXISTS service_county VARCHAR(80)");
  await pool.query("ALTER TABLE quote_requests ADD COLUMN IF NOT EXISTS request_type VARCHAR(20) NOT NULL DEFAULT 'quote'");
  await pool.query("ALTER TABLE quote_requests ADD COLUMN IF NOT EXISTS payment_status VARCHAR(20) NOT NULL DEFAULT 'unpaid'");
  await pool.query("ALTER TABLE quote_requests ADD COLUMN IF NOT EXISTS paid_at TIMESTAMPTZ");
  await pool.query("ALTER TABLE quote_requests ADD COLUMN IF NOT EXISTS payment_reference VARCHAR(120)");
  await pool.query("ALTER TABLE quote_requests ADD COLUMN IF NOT EXISTS terms_accepted BOOLEAN NOT NULL DEFAULT FALSE");
  await pool.query("ALTER TABLE quote_requests ADD COLUMN IF NOT EXISTS terms_accepted_at TIMESTAMPTZ");
  await pool.query("ALTER TABLE quote_requests ADD COLUMN IF NOT EXISTS terms_version VARCHAR(30)");
  await pool.query("CREATE INDEX IF NOT EXISTS quote_requests_created_at_idx ON quote_requests (created_at DESC)");
  await pool.query("CREATE INDEX IF NOT EXISTS quote_requests_status_idx ON quote_requests (status)");
  await pool.query("CREATE INDEX IF NOT EXISTS quote_requests_payment_status_idx ON quote_requests (payment_status)");
  await pool.query("CREATE INDEX IF NOT EXISTS quote_requests_request_type_idx ON quote_requests (request_type)");
  await pool.query(`
    CREATE TABLE IF NOT EXISTS customer_reviews (
      id BIGSERIAL PRIMARY KEY,
      reference_number TEXT UNIQUE,
      display_name VARCHAR(100) NOT NULL,
      rating SMALLINT NOT NULL CHECK (rating BETWEEN 1 AND 5),
      review_text TEXT NOT NULL,
      allow_publication BOOLEAN NOT NULL DEFAULT FALSE,
      status VARCHAR(20) NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','approved','rejected')),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    )
  `);
  await pool.query("CREATE INDEX IF NOT EXISTS customer_reviews_created_at_idx ON customer_reviews (created_at DESC)");
  await pool.query("CREATE INDEX IF NOT EXISTS customer_reviews_status_idx ON customer_reviews (status)");
}

app.get("/api/health", async (_req, res) => {
  try {
    await pool.query("SELECT 1");
    res.json({ ok: true, database: "connected" });
  } catch {
    res.status(503).json({ ok: false, database: "unavailable" });
  }
});

app.get("/owner", (_req, res) => {
  res.sendFile(path.join(__dirname, "public", "owner.html"));
});

app.post("/api/requests", requestLimiter, async (req, res) => {
  try {
    // Honeypot field: bots are quietly accepted but not written to the database.
    if (clean(req.body.website, 200)) {
      return res.status(202).json({ ok: true, requestNumber: "received" });
    }
    const name = clean(req.body.name, 140);
    const phone = clean(req.body.phone, 50);
    const email = clean(req.body.email, 254).toLowerCase();
    const packageCode = clean(req.body.package, 20);
    const pack = PACKAGES[packageCode];
    const address = clean(req.body.address, 255);
    const city = clean(req.body.city, 120);
    const serviceCounty = clean(req.body.county, 80);
    const zip = clean(req.body.zip, 10);
    const preferredDateRaw = clean(req.body.date, 10);
    const preferredDate = preferredDateRaw ? validDate(preferredDateRaw) : null;
    const preferredTime = clean(req.body.time, 40);
    const details = clean(req.body.details, 4000);
    const requestType = req.body.purchaseMode === true ? "package_order" : "quote";

    if (req.body?.termsAccepted !== true) {
      return res.status(400).json({ error: "Please review and accept the service policies before submitting your quote request." });
    }
    if (!name || !phone || !validEmail(email) || !pack || !address || !city || !SERVICE_COUNTIES.has(serviceCounty) || !/^\d{5}$/.test(zip) || !details) {
      return res.status(400).json({ error: "Please complete all required fields with valid contact information." });
    }
    if (preferredDateRaw && !preferredDate) {
      return res.status(400).json({ error: "Please choose a valid preferred service date." });
    }
    if (preferredDate && preferredDate < LAUNCH_DATE) {
      return res.status(400).json({ error: "Service appointments are planned to begin April 3, 2027. Please choose that date or a later date." });
    }

    const inserted = await pool.query(
      `INSERT INTO quote_requests
       (customer_name, phone, email, package_code, package_name, package_price, request_type,
        project_address, city, service_county, zip_code, preferred_service_date, preferred_service_time, rooms_and_furniture,
        terms_accepted, terms_accepted_at, terms_version)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,NOW(),$16)
       RETURNING id, created_at`,
      [name, phone, email, packageCode, pack.name, pack.price, requestType, address, city, serviceCounty, zip, preferredDate, preferredTime || null, details, true, "2027-01-02-full-prepay"]
    );
    const row = inserted.rows[0];
    const year = new Date(row.created_at).getFullYear();
    const requestNumber = `CE-${year}-${String(row.id).padStart(6, "0")}`;
    await pool.query("UPDATE quote_requests SET request_number = $1 WHERE id = $2", [requestNumber, row.id]);
    res.status(201).json({
      ok: true,
      requestNumber,
      message: requestType === "package_order"
        ? "Your package order request has been received. No payment has been taken and no appointment is confirmed. Clayton's Express will review the details and send secure payment instructions. Full payment is required before the appointment is confirmed."
        : "Your quote request has been received. Clayton's Express will review it and contact you. Your preferred date is not confirmed."
    });
  } catch (error) {
    console.error("Quote request could not be saved:", error.message);
    res.status(500).json({ error: "We could not save your request. Please try again or call us." });
  }
});

app.post("/api/reviews", reviewLimiter, async (req, res) => {
  try {
    // Honeypot field: bots are quietly accepted but not written to the database.
    if (clean(req.body.website, 200)) {
      return res.status(202).json({ ok: true });
    }
    const displayName = clean(req.body.displayName, 100);
    const rating = Number(req.body.rating);
    const reviewText = clean(req.body.review, 2500);
    const allowPublication = req.body.allowPublication === true;

    if (displayName.length < 2 || !Number.isInteger(rating) || rating < 1 || rating > 5 ||
        reviewText.length < 20 || reviewText.length > 2500) {
      return res.status(400).json({ error: "Please provide your name, a 1–5 star rating, and at least 20 characters of feedback." });
    }

    const inserted = await pool.query(
      `INSERT INTO customer_reviews (display_name, rating, review_text, allow_publication)
       VALUES ($1, $2, $3, $4)
       RETURNING id, created_at`,
      [displayName, rating, reviewText, allowPublication]
    );
    const row = inserted.rows[0];
    const year = new Date(row.created_at).getFullYear();
    const referenceNumber = `CE-REV-${year}-${String(row.id).padStart(6, "0")}`;
    await pool.query("UPDATE customer_reviews SET reference_number = $1 WHERE id = $2", [referenceNumber, row.id]);

    res.status(201).json({
      ok: true,
      referenceNumber,
      message: "Thank you for sharing your experience. Your feedback has been sent to Clayton's Express for review. It will not appear publicly unless approved."
    });
  } catch (error) {
    console.error("Customer feedback could not be saved:", error.message);
    res.status(500).json({ error: "We could not save your feedback. Please try again." });
  }
});

app.get("/api/reviews/public", async (_req, res) => {
  try {
    const result = await pool.query(
      `SELECT reference_number, display_name, rating, review_text, created_at
       FROM customer_reviews
       WHERE status = 'approved' AND allow_publication = TRUE
       ORDER BY created_at DESC
       LIMIT 12`
    );
    res.json({ reviews: result.rows });
  } catch (error) {
    console.error("Published reviews could not be loaded:", error.message);
    res.status(500).json({ error: "Published reviews are temporarily unavailable." });
  }
});

app.post("/api/admin/login", loginLimiter, (req, res) => {
  if (!ADMIN_PASSWORD || !SESSION_SECRET) {
    return res.status(503).json({ error: "Owner access is not configured. Add ADMIN_PASSWORD and SESSION_SECRET in Render." });
  }
  const password = String(req.body?.password ?? "");
  if (!safeEqual(password, ADMIN_PASSWORD)) {
    return res.status(401).json({ error: "The password was not accepted." });
  }
  const sessionToken = createSession();
  res.cookie(COOKIE_NAME, sessionToken, {
    httpOnly: true,
    secure: true,
    sameSite: "lax",
    path: "/",
    maxAge: SESSION_HOURS * 60 * 60 * 1000
  });
  res.setHeader("Cache-Control", "no-store");
  // Return a short-lived token as a fallback for strict browser cookie settings.
  res.json({ ok: true, token: sessionToken });
});

app.post("/api/admin/logout", requireOwner, (_req, res) => {
  res.clearCookie(COOKIE_NAME, {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "strict",
    path: "/"
  });
  res.json({ ok: true });
});

app.get("/api/admin/summary", requireOwner, async (_req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        COUNT(*)::int AS total,
        COUNT(*) FILTER (WHERE status = 'new')::int AS "new",
        COUNT(*) FILTER (WHERE status = 'reviewing')::int AS "reviewing",
        COUNT(*) FILTER (WHERE status = 'quoted')::int AS "quoted",
        COUNT(*) FILTER (WHERE status = 'scheduled')::int AS "scheduled",
        COUNT(*) FILTER (WHERE status = 'completed')::int AS "completed",
        COUNT(*) FILTER (WHERE created_at >= date_trunc('day', NOW()))::int AS today
      FROM quote_requests
    `);
    res.json(result.rows[0]);
  } catch (error) {
    console.error("Dashboard summary failed:", error.message);
    res.status(500).json({ error: "Could not load dashboard summary." });
  }
});

app.get("/api/admin/requests", requireOwner, async (req, res) => {
  try {
    const status = clean(req.query.status, 20);
    const params = [];
    let where = "";
    if (status && status !== "all") {
      if (!STATUSES.includes(status)) return res.status(400).json({ error: "Unknown request status." });
      params.push(status);
      where = "WHERE status = $1";
    }
    const result = await pool.query(
      `SELECT id, request_number, customer_name, phone, email, package_code, package_name,
              package_price, request_type, payment_status, paid_at, payment_reference,
              project_address, city, service_county, zip_code, preferred_service_date,
              preferred_service_time, rooms_and_furniture, terms_accepted, terms_accepted_at, terms_version, status, created_at, updated_at
       FROM quote_requests ${where}
       ORDER BY created_at DESC
       LIMIT 300`,
      params
    );
    res.json({ requests: result.rows });
  } catch (error) {
    console.error("Dashboard request list failed:", error.message);
    res.status(500).json({ error: "Could not load quote requests." });
  }
});

app.patch("/api/admin/requests/:id", requireOwner, async (req, res) => {
  const id = Number(req.params.id);
  const hasStatus = Object.prototype.hasOwnProperty.call(req.body || {}, "status");
  const hasPaymentStatus = Object.prototype.hasOwnProperty.call(req.body || {}, "paymentStatus");
  const status = hasStatus ? clean(req.body.status, 20) : null;
  const paymentStatus = hasPaymentStatus ? clean(req.body.paymentStatus, 20) : null;
  const paymentReference = hasPaymentStatus ? clean(req.body.paymentReference, 120) : null;

  if (!Number.isSafeInteger(id) || id < 1 || (!hasStatus && !hasPaymentStatus) ||
      (hasStatus && !STATUSES.includes(status)) ||
      (hasPaymentStatus && !PAYMENT_STATUSES.includes(paymentStatus))) {
    return res.status(400).json({ error: "Invalid request, request status, or payment status." });
  }

  try {
    const currentResult = await pool.query(
      "SELECT status, payment_status FROM quote_requests WHERE id = $1",
      [id]
    );
    if (!currentResult.rowCount) return res.status(404).json({ error: "Quote request not found." });

    const nextStatus = hasStatus ? status : currentResult.rows[0].status;
    const nextPaymentStatus = hasPaymentStatus ? paymentStatus : currentResult.rows[0].payment_status;

    if (["scheduled", "completed"].includes(nextStatus) && nextPaymentStatus !== "paid") {
      return res.status(409).json({ error: "Payment must be verified and marked paid before an appointment can be scheduled or completed." });
    }

    const updateSql = "UPDATE quote_requests SET status = $1, payment_status = $2, " +
      "paid_at = CASE WHEN $2 = 'paid' THEN COALESCE(paid_at, NOW()) ELSE paid_at END, " +
      "payment_reference = CASE WHEN $3 IS NOT NULL AND $3 <> '' THEN $3 ELSE payment_reference END, " +
      "updated_at = NOW() WHERE id = $4 " +
      "RETURNING id, request_number, status, payment_status, paid_at, payment_reference";
    const result = await pool.query(updateSql, [nextStatus, nextPaymentStatus, paymentReference, id]);
    res.json({ ok: true, request: result.rows[0] });
  } catch (error) {
    console.error("Quote request update failed:", error.message);
    res.status(500).json({ error: "Could not update this request." });
  }
});

app.get("/api/admin/reviews", requireOwner, async (req, res) => {
  try {
    const status = clean(req.query.status, 20);
    const allowed = ["pending", "approved", "rejected"];
    const params = [];
    let where = "";
    if (status && status !== "all") {
      if (!allowed.includes(status)) return res.status(400).json({ error: "Unknown review status." });
      params.push(status);
      where = "WHERE status = $1";
    }
    const result = await pool.query(
      `SELECT id, reference_number, display_name, rating, review_text, allow_publication,
              status, created_at, updated_at
       FROM customer_reviews ${where}
       ORDER BY created_at DESC
       LIMIT 300`,
      params
    );
    res.json({ reviews: result.rows });
  } catch (error) {
    console.error("Dashboard reviews failed:", error.message);
    res.status(500).json({ error: "Could not load customer feedback." });
  }
});

app.patch("/api/admin/reviews/:id", requireOwner, async (req, res) => {
  const id = Number(req.params.id);
  const status = clean(req.body?.status, 20);
  if (!Number.isSafeInteger(id) || id < 1 || !["approved", "rejected"].includes(status)) {
    return res.status(400).json({ error: "Invalid review or status." });
  }
  try {
    const result = await pool.query(
      `UPDATE customer_reviews
       SET status = $1, updated_at = NOW()
       WHERE id = $2 AND ($1 <> 'approved' OR allow_publication = TRUE)
       RETURNING id, reference_number, status`,
      [status, id]
    );
    if (!result.rowCount) {
      return res.status(409).json({ error: "This review was not found or the customer has not given permission to publish it." });
    }
    res.json({ ok: true, review: result.rows[0] });
  } catch (error) {
    console.error("Review update failed:", error.message);
    res.status(500).json({ error: "Could not update this review." });
  }
});

app.use((_req, res) => res.status(404).json({ error: "Not found." }));

async function start() {
  await initializeDatabase();
  app.listen(PORT, "0.0.0.0", () => {
    console.log(`Clayton's Express request API is listening on ${PORT}`);
  });
}
start().catch((error) => {
  console.error("API startup failed:", error.message);
  process.exit(1);
});

require("dotenv").config();
const express = require("express");
const path = require("path");\nconst fs = require("fs");
const helmet = require("helmet");
const session = require("express-session");
const PgSession = require("connect-pg-simple")(session);
const { Pool } = require("pg");
const passport = require("passport");
const GoogleStrategy = require("passport-google-oauth20").Strategy;
const { rateLimit } = require("express-rate-limit");

const app = express();
const port = Number(process.env.PORT || 3000);
const pool = process.env.DATABASE_URL ? new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === "false" ? false : { rejectUnauthorized: false }
}) : null;

app.set("trust proxy", 1);
app.disable("x-powered-by");
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: "32kb" }));
app.use(express.urlencoded({ extended: false, limit: "16kb" }));
function sameOriginForWrites(req, res, next) {
  if (!["POST", "PUT", "PATCH", "DELETE"].includes(req.method)) return next();
  const origin = req.get("origin");
  if (!origin) return res.status(403).json({ error: "Запрос без Origin запрещён." });
  try {
    const parsed = new URL(origin);
    if (parsed.host !== req.get("host") || (process.env.NODE_ENV === "production" && parsed.protocol !== "https:")) {
      return res.status(403).json({ error: "Недопустимый источник запроса." });
    }
    next();
  } catch {
    return res.status(403).json({ error: "Некорректный Origin." });
  }
}
app.use(sameOriginForWrites);

const requiredEnv = ["DATABASE_URL", "SESSION_SECRET", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET", "GOOGLE_CALLBACK_URL", "ADMIN_OWNER_EMAIL"];
const missingEnv = () => requiredEnv.filter(key => !process.env[key]);

if (pool) {
  app.use(session({
    store: new PgSession({ pool, tableName: "user_sessions", createTableIfMissing: true }),
    secret: process.env.SESSION_SECRET || "not-configured",
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true,
      sameSite: "lax",
      secure: process.env.NODE_ENV === "production",
      maxAge: 7 * 24 * 60 * 60 * 1000
    }
  }));
} else {
  app.use(session({
    secret: process.env.SESSION_SECRET || "local-development-only-change-me",
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: "lax", secure: false, maxAge: 86400000 }
  }));
}
app.use(passport.initialize());
app.use(passport.session());

passport.serializeUser((user, done) => done(null, user.id));
passport.deserializeUser(async (id, done) => {
  try {
    if (!pool) return done(null, false);
    const result = await pool.query("SELECT id, google_id, email, display_name, avatar_url, created_at FROM users WHERE id = $1", [id]);
    done(null, result.rows[0] || false);
  } catch (error) { done(error); }
});

if (process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET && process.env.GOOGLE_CALLBACK_URL) {
  passport.use(new GoogleStrategy({
    clientID: process.env.GOOGLE_CLIENT_ID,
    clientSecret: process.env.GOOGLE_CLIENT_SECRET,
    callbackURL: process.env.GOOGLE_CALLBACK_URL,
    state: true
  }, async (_accessToken, _refreshToken, profile, done) => {
    try {
      if (!pool) return done(new Error("Database is not configured"));
      const email = String(profile.emails?.[0]?.value || "").toLowerCase();
      if (!email || profile._json?.email_verified !== true) return done(null, false, { message: "Google не подтвердил адрес почты." });
      const result = await pool.query(
        `INSERT INTO users (google_id, email, display_name, avatar_url)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (google_id) DO UPDATE SET email = EXCLUDED.email, display_name = EXCLUDED.display_name, avatar_url = EXCLUDED.avatar_url
         RETURNING id, google_id, email, display_name, avatar_url, created_at`,
        [profile.id, email, profile.displayName || email, profile.photos?.[0]?.value || null]
      );
      await writeAudit(result.rows[0].id, "auth.google.success", { email });
      done(null, result.rows[0]);
    } catch (error) { done(error); }
  }));
}

async function writeAudit(userId, action, details = {}) {
  if (!pool) return;
  try {
    await pool.query("INSERT INTO audit_logs (user_id, action, details, ip) VALUES ($1, $2, $3, $4)",
      [userId || null, action, details, null]);
  } catch (error) { console.error("audit write failed:", error.message); }
}
async function isAdmin(user) {
  if (!user || !pool) return false;
  const owner = String(process.env.ADMIN_OWNER_EMAIL || "").toLowerCase();
  if (user.email === owner) return true;
  const result = await pool.query("SELECT 1 FROM admins WHERE user_id = $1", [user.id]);
  return result.rowCount > 0;
}
function requireLogin(req, res, next) {
  if (!req.isAuthenticated?.()) return res.status(401).json({ error: "Требуется вход через Google." });
  next();
}
async function requireAdmin(req, res, next) {
  try {
    if (!await isAdmin(req.user)) return res.status(403).json({ error: "Нет доступа." });
    next();
  } catch (error) { next(error); }
}
async function requireOwner(req, res, next) {
  if (!req.user || req.user.email !== String(process.env.ADMIN_OWNER_EMAIL || "").toLowerCase()) {
    return res.status(403).json({ error: "Только владелец магазина может управлять администраторами." });
  }
  next();
}

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: "draft-7", legacyHeaders: false });
app.get("/api/status", (_req, res) => res.json({
  ok: true,
  authConfigured: Boolean(process.env.GOOGLE_CLIENT_ID && process.env.GOOGLE_CLIENT_SECRET && process.env.GOOGLE_CALLBACK_URL),
  databaseConfigured: Boolean(pool),
  setupRequired: missingEnv()
}));
app.get("/auth/google", authLimiter, (req, res, next) => {
  if (!pool || !process.env.GOOGLE_CLIENT_ID) return res.status(503).send("Вход Google пока не настроен владельцем магазина.");
  passport.authenticate("google", { scope: ["profile", "email"], prompt: "select_account" })(req, res, next);
});
app.get("/auth/google/callback", authLimiter, (req, res, next) => {
  passport.authenticate("google", { failureRedirect: "/?login=failed" }, (error, user) => {
    if (error || !user) return res.redirect("/?login=failed");
    req.logIn(user, async loginError => {
      if (loginError) return next(loginError);
      await writeAudit(user.id, "auth.session.created");
      res.redirect("/");
    });
  })(req, res, next);
});
app.post("/auth/logout", requireLogin, (req, res, next) => {
  const id = req.user.id;
  req.logout(async error => {
    if (error) return next(error);
    await writeAudit(id, "auth.logout");
    req.session.destroy(() => res.json({ ok: true }));
  });
});
app.get("/api/me", async (req, res, next) => {
  try {
    if (!req.isAuthenticated?.()) return res.json({ user: null, isAdmin: false });
    res.json({ user: req.user, isAdmin: await isAdmin(req.user), isOwner: req.user.email === String(process.env.ADMIN_OWNER_EMAIL || "").toLowerCase() });
  } catch (error) { next(error); }
});
app.get("/api/admin/stats", requireLogin, requireAdmin, async (_req, res, next) => {
  try {
    const [users, orders, totals, recent] = await Promise.all([
      pool.query("SELECT COUNT(*)::int AS count FROM users"),
      pool.query("SELECT status, COUNT(*)::int AS count FROM orders GROUP BY status"),
      pool.query("SELECT COALESCE(SUM(amount),0)::numeric AS revenue FROM orders WHERE status = 'paid'"),
      pool.query("SELECT date_trunc('day', created_at)::date AS day, COUNT(*)::int AS count, COALESCE(SUM(amount) FILTER (WHERE status='paid'),0)::numeric AS revenue FROM orders WHERE created_at >= NOW() - INTERVAL '30 days' GROUP BY 1 ORDER BY 1")
    ]);
    res.json({ users: users.rows[0].count, orders: orders.rows, revenue: totals.rows[0].revenue, daily: recent.rows });
  } catch (error) { next(error); }
});
app.get("/api/admin/logs", requireLogin, requireAdmin, async (req, res, next) => {
  try {
    const limit = Math.min(100, Math.max(1, Number(req.query.limit) || 50));
    const result = await pool.query(
      "SELECT l.id, l.action, l.details, l.created_at, u.email FROM audit_logs l LEFT JOIN users u ON u.id=l.user_id ORDER BY l.created_at DESC LIMIT $1",
      [limit]
    );
    res.json({ logs: result.rows });
  } catch (error) { next(error); }
});
app.get("/api/admin/admins", requireLogin, requireOwner, async (_req, res, next) => {
  try {
    const result = await pool.query("SELECT a.user_id, u.email, u.display_name, a.created_at FROM admins a JOIN users u ON u.id=a.user_id ORDER BY a.created_at");
    res.json({ admins: result.rows });
  } catch (error) { next(error); }
});
app.post("/api/admin/admins", requireLogin, requireOwner, async (req, res, next) => {
  try {
    const email = String(req.body.email || "").trim().toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return res.status(400).json({ error: "Укажи корректную почту Google." });
    if (email === String(process.env.ADMIN_OWNER_EMAIL).toLowerCase()) return res.status(400).json({ error: "Владелец уже имеет полный доступ." });
    const user = await pool.query("SELECT id FROM users WHERE email=$1", [email]);
    if (!user.rowCount) return res.status(404).json({ error: "Пользователь должен сначала войти на сайт через Google." });
    await pool.query("INSERT INTO admins (user_id, added_by) VALUES ($1,$2) ON CONFLICT (user_id) DO NOTHING", [user.rows[0].id, req.user.id]);
    await writeAudit(req.user.id, "admin.add", { email });
    res.json({ ok: true });
  } catch (error) { next(error); }
});
app.delete("/api/admin/admins/:userId", requireLogin, requireOwner, async (req, res, next) => {
  try {
    await pool.query("DELETE FROM admins WHERE user_id=$1", [req.params.userId]);
    await writeAudit(req.user.id, "admin.remove", { userId: req.params.userId });
    res.json({ ok: true });
  } catch (error) { next(error); }
});

app.use((req, res, next) => {
  if (["/server.js", "/schema.sql", "/.env.example", "/admin.html", "/package.json", "/SETUP.md"].includes(req.path)) {
    return res.sendStatus(404);
  }
  next();
});
app.use(express.static(path.join(__dirname), { index: "index.html", dotfiles: "ignore" }));
app.get("/admin", requireLogin, requireAdmin, (_req, res) => res.sendFile(path.join(__dirname, "admin.html")));
app.use((error, _req, res, _next) => {
  console.error("request failed:", error.message);
  res.status(500).json({ error: "Внутренняя ошибка сервера." });
});
async function start() {
  if (pool) {
    const schema = fs.readFileSync(path.join(__dirname, "schema.sql"), "utf8");
    await pool.query(schema);
    console.log("Database schema is ready");
  } else {
    console.warn("DATABASE_URL is missing; Google login and admin data are unavailable");
  }
  app.listen(port, () => console.log("SlivaWorld store listening on", port));
}
start().catch(error => {
  console.error("Startup failed:", error.message);
  process.exit(1);
});
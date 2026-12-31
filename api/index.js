// ReBuild backend. It runs on Vercel, where nothing can be saved to disk or
// kept in memory between requests. So accounts, logins, listings and photos all
// live in the Turso database.
// Please DON'T switch to better-sqlite3, express-session or an uploads folder:
// they work on a laptop but crash on Vercel.

const express = require("express");
const { rateLimit } = require("express-rate-limit");
const { createClient } = require("@libsql/client");
const bcrypt = require("bcryptjs");
const multer = require("multer");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 3000;

// Vercel sits in front of the app as a proxy, so trust it for the visitor's IP
if (process.env.VERCEL) app.set("trust proxy", 1);

// ---------- Database ----------

let dbReady;

async function connect() {
 // Turso when deployed, a local SQLite file on your computer
 const url = process.env.TURSO_DATABASE_URL ||
  (process.env.VERCEL ? "" : "file:rebuild.db");

 if (!url) {
  const error = new Error("Database is not configured.");
  error.status = 503;
  error.expose = true;
  throw error;
 }

 const db = createClient({ url, authToken: process.env.TURSO_AUTH_TOKEN });

 await db.batch([
  `CREATE TABLE IF NOT EXISTS users (
   id INTEGER PRIMARY KEY AUTOINCREMENT,
   username TEXT NOT NULL UNIQUE,
   password TEXT NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS sessions (
   token_hash TEXT PRIMARY KEY,
   user_id INTEGER NOT NULL,
   expires_at INTEGER NOT NULL
  )`,
  `CREATE TABLE IF NOT EXISTS listings (
   id INTEGER PRIMARY KEY AUTOINCREMENT,
   owner INTEGER,
   name TEXT NOT NULL,
   category TEXT,
   quantity TEXT,
   price TEXT,
   phone TEXT,
   address TEXT,
   description TEXT,
   image TEXT,
   status TEXT DEFAULT 'Available'
  )`,
  `CREATE TABLE IF NOT EXISTS material_images (
   id TEXT PRIMARY KEY,
   mime_type TEXT NOT NULL,
   data BLOB NOT NULL
  )`
 ], "write");

 // Keep showing materials added before accounts existed. They have no owner.
 const { rows: oldColumns } = await db.execute("PRAGMA table_info(materials)");
 if (oldColumns.some(column => column.name === "image_path")) {
  await db.execute(`
   INSERT OR IGNORE INTO listings
   (id, name, category, quantity, address, description, image)
   SELECT id, name, category, quantity, location, description, image_path
   FROM materials
  `);
 }

 return db;
}

// Connect once and reuse it; if connecting fails, the next request tries again
function getDb() {
 if (!dbReady) {
  dbReady = connect().catch(error => {
   dbReady = undefined;
   throw error;
  });
 }
 return dbReady;
}

async function query(sql, args = []) {
 const db = await getDb();
 return db.execute({ sql, args });
}

// ---------- Logins ----------

const COOKIE = "rebuild_session";
const SESSION_MS = 7 * 24 * 60 * 60 * 1000;
const cookieOptions = {
 httpOnly: true,
 sameSite: "lax",
 secure: !!process.env.VERCEL,
 path: "/"
};

// Only a hash is stored, so a database leak doesn't expose usable logins
const hashToken = token =>
 crypto.createHash("sha256").update(token).digest("hex");

function getToken(req) {
 const match = (req.headers.cookie || "")
  .match(new RegExp("(?:^|;\\s*)" + COOKIE + "=([a-f0-9]{64})"));
 return match ? match[1] : null;
}

async function startSession(res, userId) {
 const token = crypto.randomBytes(32).toString("hex");
 const db = await getDb();
 await db.batch([
  { sql: "DELETE FROM sessions WHERE expires_at < ?", args: [Date.now()] },
  {
   sql: "INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(?,?,?)",
   args: [hashToken(token), userId, Date.now() + SESSION_MS]
  }
 ], "write");
 res.cookie(COOKIE, token, { ...cookieOptions, maxAge: SESSION_MS });
}

async function currentUser(req) {
 const token = getToken(req);
 if (!token) return null;
 const { rows: [user] } = await query(`
  SELECT u.id, u.username FROM sessions s
  JOIN users u ON u.id = s.user_id
  WHERE s.token_hash = ? AND s.expires_at > ?
 `, [hashToken(token), Date.now()]);
 return user || null;
}

const loginRequired = async (req, res, next) => {
 req.user = await currentUser(req);
 if (!req.user) return res.status(401).json({ error: "Login required" });
 next();
};

// ---------- Middleware ----------

app.use(express.json({ limit: "20kb" }));

// Slow down password guessing
const authLimit = rateLimit({
 windowMs: 15 * 60 * 1000,
 limit: 20,
 message: { error: "Too many attempts. Please try again in 15 minutes." }
});

const upload = multer({
 storage: multer.memoryStorage(),
 // Vercel rejects requests above 4.5 MB
 limits: { fileSize: 4 * 1024 * 1024, files: 1 },
 fileFilter: (req, file, cb) => {
  if (["image/jpeg", "image/png", "image/webp"].includes(file.mimetype))
   return cb(null, true);
  const error = new Error("Only JPG, PNG and WEBP images are allowed.");
  error.status = 400;
  error.expose = true;
  cb(error);
 }
});

const text = (value, max) =>
 typeof value === "string" ? value.trim().slice(0, max) : "";

const imageIdOf = image => String(image || "").replace("/api/images/", "");

const insertImage = (id, file) => ({
 sql: "INSERT INTO material_images(id,mime_type,data) VALUES(?,?,?)",
 args: [id, file.mimetype, file.buffer]
});

const deleteImage = image => ({
 sql: "DELETE FROM material_images WHERE id=?",
 args: [imageIdOf(image)]
});

// ---------- Accounts ----------

app.get("/api/health", (req, res) =>
 res.json({ status: "Server running", project: "ReBuild" })
);

app.post("/api/register", authLimit, async (req, res) => {
 const { username, password } = req.body || {};
 if (typeof username !== "string" || !/^[a-zA-Z0-9_]{3,20}$/.test(username) ||
  typeof password !== "string" || password.length < 8)
  return res.status(400).json({ error: "Use a 3–20 character username and password of at least 8 characters." });

 const hash = await bcrypt.hash(password, 12);
 const { rows: [user] } = await query(
  "INSERT INTO users(username,password) VALUES(?,?) ON CONFLICT DO NOTHING RETURNING id",
  [username, hash]
 );
 if (!user) return res.status(409).json({ error: "Username already exists." });

 await startSession(res, user.id);
 res.json({ message: "Account created!" });
});

app.post("/api/login", authLimit, async (req, res) => {
 const { username, password } = req.body || {};
 const { rows: [user] } = await query(
  "SELECT * FROM users WHERE username=?", [String(username || "")]
 );
 if (!user || !(await bcrypt.compare(String(password || ""), user.password)))
  return res.status(401).json({ error: "Incorrect username or password." });

 await startSession(res, user.id);
 res.json({ message: "Welcome back!" });
});

app.post("/api/logout", async (req, res) => {
 const token = getToken(req);
 if (token) await query("DELETE FROM sessions WHERE token_hash=?", [hashToken(token)]);
 res.clearCookie(COOKIE, cookieOptions);
 res.json({ message: "Logged out" });
});

app.get("/api/me", async (req, res) => {
 const user = await currentUser(req);
 res.json({ loggedIn: !!user, username: user ? user.username : "" });
});

// ---------- Listings ----------

app.get("/api/images/:id", async (req, res) => {
 const { rows: [image] } = await query(
  "SELECT mime_type, data FROM material_images WHERE id=?", [req.params.id]
 );
 if (!image) return res.status(404).json({ error: "Image not found" });
 // A photo never changes, so browsers and Vercel can cache it
 res.set("Cache-Control", "public, max-age=86400, s-maxage=86400, immutable");
 res.set("X-Content-Type-Options", "nosniff");
 res.type(image.mime_type).send(Buffer.from(image.data));
});

app.get("/api/materials", async (req, res) => {
 const q = "%" + String(req.query.q || "") + "%";
 const { rows } = await query(`
 SELECT m.*, u.username AS seller FROM listings m
 LEFT JOIN users u ON u.id=m.owner
 WHERE m.name LIKE ? OR m.category LIKE ? OR m.address LIKE ?
 ORDER BY m.id DESC
 `, [q, q, q]);
 res.json(rows);
});

app.get("/api/materials/:id", async (req, res) => {
 const { rows: [item] } = await query("SELECT * FROM listings WHERE id=?", [req.params.id]);
 if (!item) return res.status(404).json({ error: "Not found" });
 res.json(item);
});

app.post("/api/materials", loginRequired, upload.single("image"), async (req, res) => {
 const b = req.body || {};
 const name = text(b.name, 60);
 if (!name) return res.status(400).json({ error: "Material name required" });

 const imageId = req.file ? crypto.randomUUID() : null;
 const statements = [{
  sql: `INSERT INTO listings(owner,name,category,quantity,price,phone,address,description,image)
  VALUES(?,?,?,?,?,?,?,?,?) RETURNING id`,
  args: [req.user.id, name, text(b.category, 60), text(b.quantity, 60),
   text(b.price, 60), text(b.phone, 30), text(b.address, 120),
   text(b.description, 1000), imageId ? "/api/images/" + imageId : ""]
 }];
 if (imageId) statements.push(insertImage(imageId, req.file));

 // The listing and its photo are saved together: both, or neither
 const db = await getDb();
 const [{ rows: [saved] }] = await db.batch(statements, "write");
 res.json({ message: "Material uploaded", id: saved.id });
});

async function ownListing(req) {
 const { rows: [item] } = await query(
  "SELECT * FROM listings WHERE id=? AND owner=?", [req.params.id, req.user.id]
 );
 return item;
}

app.put("/api/materials/:id", loginRequired, upload.single("image"), async (req, res) => {
 const item = await ownListing(req);
 if (!item) return res.status(403).json({ error: "You cannot edit this listing" });

 const b = req.body || {};
 const field = (key, max) => b[key] === undefined ? item[key] : text(b[key], max);
 const imageId = req.file ? crypto.randomUUID() : null;

 const statements = [{
  sql: `UPDATE listings SET name=?,category=?,quantity=?,price=?,phone=?,address=?,description=?,image=?
  WHERE id=? AND owner=?`,
  args: [text(b.name, 60) || item.name, field("category", 60), field("quantity", 60),
   field("price", 60), field("phone", 30), field("address", 120),
   field("description", 1000), imageId ? "/api/images/" + imageId : item.image,
   item.id, req.user.id]
 }];
 if (imageId) statements.push(insertImage(imageId, req.file), deleteImage(item.image));

 const db = await getDb();
 await db.batch(statements, "write");
 res.json({ message: "Updated" });
});

app.patch("/api/materials/:id", loginRequired, async (req, res) => {
 const { status } = req.body || {};
 if (!["Sold", "Available"].includes(status))
  return res.status(400).json({ error: "Invalid status" });
 const result = await query(
  "UPDATE listings SET status=? WHERE id=? AND owner=?",
  [status, req.params.id, req.user.id]
 );
 if (!result.rowsAffected) return res.status(403).json({ error: "Not your listing" });
 res.json({ message: "Status updated" });
});

app.delete("/api/materials/:id", loginRequired, async (req, res) => {
 const item = await ownListing(req);
 if (!item) return res.status(403).json({ error: "Not your listing" });
 const db = await getDb();
 await db.batch([
  { sql: "DELETE FROM listings WHERE id=? AND owner=?", args: [item.id, req.user.id] },
  deleteImage(item.image)
 ], "write");
 res.json({ message: "Deleted" });
});

// ---------- Errors and startup ----------

app.use((error, req, res, next) => {
 if (res.headersSent) return next(error);
 if (error instanceof multer.MulterError) {
  return res.status(400).json({
   error: error.code === "LIMIT_FILE_SIZE" ? "Image size must be below 4 MB." : error.message
  });
 }
 const status = error.status || 500;
 if (status >= 500) console.error(error);
 res.status(status).json({
  error: error.expose ? error.message : "Something went wrong on the server."
 });
});

// Only when run directly (npm start). Vercel serves the page itself and uses the export.
if (require.main === module) {
 app.get("/", (req, res) => res.sendFile(path.join(__dirname, "..", "index.html")));
 app.listen(PORT, () => console.log("ReBuild running at http://localhost:" + PORT));
}

module.exports = app;

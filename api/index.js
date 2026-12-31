require("dotenv").config();

const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const multer = require("multer");
const crypto = require("crypto");
const path = require("path");
const fs = require("fs");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");

const app = express();
const db = new Database("rebuild.db");

fs.mkdirSync("uploads", { recursive: true });

app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));

app.use("/uploads", express.static(path.join(__dirname, "uploads")));
app.use(express.static(path.join(__dirname, "public")));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10
});

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  recovery_hash TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS materials (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id INTEGER NOT NULL,
  name TEXT NOT NULL,
  category TEXT,
  quantity TEXT,
  price TEXT,
  phone TEXT,
  address TEXT,
  description TEXT,
  image TEXT,
  status TEXT DEFAULT 'Available',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY(owner_id) REFERENCES users(id)
);
`);

const upload = multer({
  storage: multer.diskStorage({
    destination: "uploads/",
    filename: (req, file, cb) => {
      cb(null, crypto.randomUUID() + path.extname(file.originalname).toLowerCase());
    }
  }),
  limits: { fileSize: 5 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = ["image/jpeg", "image/png", "image/webp"];
    if (!allowed.includes(file.mimetype)) {
      return cb(new Error("Only JPG, PNG and WEBP photos are allowed."));
    }
    cb(null, true);
  }
});

function loggedIn(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({ error: "Please log in." });
  }
  next();
}

function csrf(req, res, next) {
  const token = req.headers["x-csrf-token"];
  if (!token || token !== req.session.csrfToken) {
    return res.status(403).json({ error: "Invalid security token. Refresh and try again." });
  }
  next();
}

function makeToken() {
  return crypto.randomBytes(32).toString("hex");
}

function makeRecoveryCode() {
  return crypto.randomBytes(6).toString("hex").toUpperCase();
}

function deletePhoto(image) {
  if (!image) return;
  const filename = path.basename(image);
  const file = path.join(__dirname, "uploads", filename);
  if (fs.existsSync(file)) fs.unlinkSync(file);
}

// Security token for browser requests
app.get("/api/csrf", (req, res) => {
  req.session.csrfToken ||= makeToken();
  res.json({ token: req.session.csrfToken });
});

// Register: username + password only
app.post("/api/register", authLimiter, csrf, async (req, res) => {
  const { username, password } = req.body;

  if (!/^[a-zA-Z0-9_]{3,20}$/.test(username || "")) {
    return res.status(400).json({
      error: "Username must be 3–20 characters: letters, numbers or underscores."
    });
  }

  if (!password || password.length < 8 || password.length > 100) {
    return res.status(400).json({ error: "Password must be at least 8 characters." });
  }

  const recoveryCode = makeRecoveryCode();

  try {
    const passwordHash = await bcrypt.hash(password, 12);
    const recoveryHash = await bcrypt.hash(recoveryCode, 12);

    const result = db.prepare(`
      INSERT INTO users (username, password, recovery_hash)
      VALUES (?, ?, ?)
    `).run(username, passwordHash, recoveryHash);

    req.session.regenerate(err => {
      if (err) return res.status(500).json({ error: "Could not create session." });

      req.session.userId = Number(result.lastInsertRowid);
      req.session.username = username;
      req.session.csrfToken = makeToken();

      res.json({
        message: "Account created!",
        username,
        recoveryCode,
        csrfToken: req.session.csrfToken
      });
    });
  } catch (err) {
    if (err.code === "SQLITE_CONSTRAINT_UNIQUE") {
      return res.status(409).json({ error: "That username is already taken." });
    }
    res.status(500).json({ error: "Registration failed." });
  }
});

// Login
app.post("/api/login", authLimiter, csrf, async (req, res) => {
  const { username, password } = req.body;
  const user = db.prepare("SELECT * FROM users WHERE username = ?").get(username);

  if (!user || !(await bcrypt.compare(password || "", user.password))) {
    return res.status(401).json({ error: "Incorrect username or password." });
  }

  req.session.regenerate(err => {
    if (err) return res.status(500).json({ error: "Login failed." });

    req.session.userId = user.id;
    req.session.username = user.username;
    req.session.csrfToken = makeToken();

    res.json({
      message: "Logged in!",
      username: user.username,
      csrfToken: req.session.csrfToken
    });
  });
});

// Password recovery using the one-time-shown recovery code
app.post("/api/recover", authLimiter, csrf, async (req, res) => {
  const { username, recoveryCode, newPassword } = req.body;

  if (!newPassword || newPassword.length < 8 || newPassword.length > 100) {
    return res.status(400).json({ error: "New password must be at least 8 characters." });
  }

  const user = db.prepare("SELECT * FROM users WHERE username = ?").get(username);
  if (!user || !(await bcrypt.compare((recoveryCode || "").toUpperCase(), user.recovery_hash))) {
    return res.status(400).json({ error: "Invalid username or recovery code." });
  }

  const hash = await bcrypt.hash(newPassword, 12);
  db.prepare("UPDATE users SET password = ? WHERE id = ?").run(hash, user.id);
  res.json({ message: "Password changed. You can now log in." });
});

// Current account
app.get("/api/me", (req, res) => {
  res.json({
    loggedIn: !!req.session.userId,
    username: req.session.username || null
  });
});

// Logout
app.post("/api/logout", loggedIn, csrf, (req, res) => {
  req.session.destroy(() => {
    res.clearCookie("connect.sid");
    res.json({ message: "Logged out." });
  });
});

// Public materials list with search
app.get("/api/materials", (req, res) => {
  const q = `%${(req.query.q || "").slice(0, 100)}%`;

  const materials = db.prepare(`
    SELECT materials.*, users.username AS seller
    FROM materials
    JOIN users ON users.id = materials.owner_id
    WHERE materials.name LIKE ?
       OR materials.category LIKE ?
       OR materials.address LIKE ?
       OR materials.description LIKE ?
    ORDER BY materials.id DESC
  `).all(q, q, q, q);

  res.json(materials);
});

// One material
app.get("/api/materials/:id", (req, res) => {
  const material = db.prepare(`
    SELECT materials.*, users.username AS seller
    FROM materials JOIN users ON users.id = materials.owner_id
    WHERE materials.id = ?
  `).get(req.params.id);

  if (!material) return res.status(404).json({ error: "Material not found." });
  res.json(material);
});

// Create a material
app.post("/api/materials", loggedIn, csrf, upload.single("image"), (req, res) => {
  const { name, category, quantity, price, phone, address, description } = req.body;

  if (!name || !name.trim()) {
    if (req.file) deletePhoto("/uploads/" + req.file.filename);
    return res.status(400).json({ error: "Material name is required." });
  }

  const result = db.prepare(`
    INSERT INTO materials
    (owner_id, name, category, quantity, price, phone, address, description, image)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    req.session.userId,
    name.trim(),
    category || "",
    quantity || "",
    price || "",
    phone || "",
    address || "",
    description || "",
    req.file ? "/uploads/" + req.file.filename : ""
  );

  res.json({ message: "Material uploaded!", id: result.lastInsertRowid });
});

// Edit only your own material
app.put("/api/materials/:id", loggedIn, csrf, upload.single("image"), (req, res) => {
  const item = db.prepare(
    "SELECT * FROM materials WHERE id = ? AND owner_id = ?"
  ).get(req.params.id, req.session.userId);

  if (!item) {
    if (req.file) deletePhoto("/uploads/" + req.file.filename);
    return res.status(404).json({ error: "You cannot edit this listing." });
  }

  const { name, category, quantity, price, phone, address, description } = req.body;
  const newImage = req.file ? "/uploads/" + req.file.filename : item.image;

  db.prepare(`
    UPDATE materials SET
      name=?, category=?, quantity=?, price=?, phone=?,
      address=?, description=?, image=?
    WHERE id=? AND owner_id=?
  `).run(
    (name || item.name).trim(),
    category ?? item.category,
    quantity ?? item.quantity,
    price ?? item.price,
    phone ?? item.phone,
    address ?? item.address,
    description ?? item.description,
    newImage,
    req.params.id,
    req.session.userId
  );

  if (req.file) deletePhoto(item.image);
  res.json({ message: "Listing updated." });
});

// Mark sold / available: only owner
app.patch("/api/materials/:id/status", loggedIn, csrf, (req, res) => {
  const { status } = req.body;

  if (!["Available", "Sold"].includes(status)) {
    return res.status(400).json({ error: "Invalid status." });
  }

  const result = db.prepare(`
    UPDATE materials SET status=?
    WHERE id=? AND owner_id=?
  `).run(status, req.params.id, req.session.userId);

  if (!result.changes) return res.status(404).json({ error: "You do not own this listing." });
  res.json({ message: "Status updated." });
});

// Delete only your own material
app.delete("/api/materials/:id", loggedIn, csrf, (req, res) => {
  const item = db.prepare(`
    SELECT * FROM materials WHERE id=? AND owner_id=?
  `).get(req.params.id, req.session.userId);

  if (!item) return res.status(404).json({ error: "You do not own this listing." });

  db.prepare("DELETE FROM materials WHERE id=? AND owner_id=?")
    .run(req.params.id, req.session.userId);

  deletePhoto(item.image);
  res.json({ message: "Listing deleted." });
});

app.use((err, req, res, next) => {
  console.error(err);
  res.status(400).json({ error: err.message || "Something went wrong." });
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`ReBuild running at http://localhost:${PORT}`));

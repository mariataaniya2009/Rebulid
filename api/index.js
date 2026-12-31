const express = require("express");
const session = require("express-session");
const bcrypt = require("bcryptjs");
const Database = require("better-sqlite3");
const multer = require("multer");
const path = require("path");
const fs = require("fs");

const app = express();
const db = new Database("rebuild.db");

fs.mkdirSync("uploads", { recursive: true });

db.exec(`
CREATE TABLE IF NOT EXISTS users (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT UNIQUE,
 password TEXT
);
CREATE TABLE IF NOT EXISTS materials (
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 owner INTEGER,
 name TEXT,
 category TEXT,
 quantity TEXT,
 price TEXT,
 phone TEXT,
 address TEXT,
 description TEXT,
 image TEXT,
 status TEXT DEFAULT 'Available'
);
`);

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(session({
 secret: process.env.SESSION_SECRET || "change-this-secret-before-deploying",
 resave: false,
 saveUninitialized: false,
 cookie: { httpOnly: true, sameSite: "lax" }
}));

app.use("/uploads", express.static("uploads"));

const upload = multer({
 storage: multer.diskStorage({
  destination: "uploads/",
  filename: (req, file, cb) =>
   cb(null, Date.now() + "-" + Math.random().toString(36).slice(2) + path.extname(file.originalname))
 }),
 limits: { fileSize: 5 * 1024 * 1024 },
 fileFilter: (req, file, cb) =>
  cb(null, ["image/jpeg", "image/png", "image/webp"].includes(file.mimetype))
});

const loginRequired = (req, res, next) => {
 if (!req.session.user) return res.status(401).json({ error: "Login required" });
 next();
};

app.post("/api/register", async (req, res) => {
 const { username, password } = req.body;
 if (!/^[a-zA-Z0-9_]{3,20}$/.test(username || "") || !password || password.length < 8)
  return res.status(400).json({ error: "Use a 3–20 character username and password of at least 8 characters." });

 try {
  const hash = await bcrypt.hash(password, 12);
  const result = db.prepare("INSERT INTO users(username,password) VALUES(?,?)").run(username, hash);
  req.session.regenerate(err => {
   if (err) return res.status(500).json({ error: "Session error" });
   req.session.user = result.lastInsertRowid;
   req.session.username = username;
   res.json({ message: "Account created!" });
  });
 } catch {
  res.status(409).json({ error: "Username already exists." });
 }
});

app.post("/api/login", async (req, res) => {
 const user = db.prepare("SELECT * FROM users WHERE username=?").get(req.body.username);
 if (!user || !(await bcrypt.compare(req.body.password || "", user.password)))
  return res.status(401).json({ error: "Incorrect username or password." });

 req.session.regenerate(err => {
  if (err) return res.status(500).json({ error: "Login failed" });
  req.session.user = user.id;
  req.session.username = user.username;
  res.json({ message: "Welcome back!" });
 });
});

app.post("/api/logout", loginRequired, (req, res) => {
 req.session.destroy(() => res.json({ message: "Logged out" }));
});

app.get("/api/me", (req, res) =>
 res.json({ loggedIn: !!req.session.user, username: req.session.username || "" })
);

app.get("/api/materials", (req, res) => {
 const q = "%" + (req.query.q || "") + "%";
 res.json(db.prepare(`
 SELECT m.*, u.username AS seller FROM materials m
 JOIN users u ON u.id=m.owner
 WHERE m.name LIKE ? OR m.category LIKE ? OR m.address LIKE ?
 ORDER BY m.id DESC
 `).all(q, q, q));
});

app.get("/api/materials/:id", (req, res) => {
 const item = db.prepare("SELECT * FROM materials WHERE id=?").get(req.params.id);
 if (!item) return res.status(404).json({ error: "Not found" });
 res.json(item);
});

app.post("/api/materials", loginRequired, upload.single("image"), (req, res) => {
 const { name, category, quantity, price, phone, address, description } = req.body;
 if (!name) return res.status(400).json({ error: "Material name required" });
 const result = db.prepare(`
 INSERT INTO materials(owner,name,category,quantity,price,phone,address,description,image)
 VALUES(?,?,?,?,?,?,?,?,?)
 `).run(req.session.user,name,category,quantity,price,phone,address,description,
 req.file ? "/uploads/" + req.file.filename : "");
 res.json({ message: "Material uploaded", id: result.lastInsertRowid });
});

app.put("/api/materials/:id", loginRequired, upload.single("image"), (req, res) => {
 const item = db.prepare("SELECT * FROM materials WHERE id=? AND owner=?")
 .get(req.params.id, req.session.user);
 if (!item) return res.status(403).json({ error: "You cannot edit this listing" });

 const b = req.body;
 const image = req.file ? "/uploads/" + req.file.filename : item.image;
 db.prepare(`UPDATE materials SET name=?,category=?,quantity=?,price=?,phone=?,address=?,description=?,image=? WHERE id=? AND owner=?`)
 .run(b.name || item.name,b.category ?? item.category,b.quantity ?? item.quantity,
 b.price ?? item.price,b.phone ?? item.phone,b.address ?? item.address,
 b.description ?? item.description,image,item.id,req.session.user);

 if (req.file && item.image) {
  const old = path.join("uploads", path.basename(item.image));
  if (fs.existsSync(old)) fs.unlinkSync(old);
 }
 res.json({ message: "Updated" });
});

app.patch("/api/materials/:id", loginRequired, (req, res) => {
 if (!["Sold","Available"].includes(req.body.status))
  return res.status(400).json({ error: "Invalid status" });
 const result = db.prepare("UPDATE materials SET status=? WHERE id=? AND owner=?")
 .run(req.body.status,req.params.id,req.session.user);
 if (!result.changes) return res.status(403).json({ error: "Not your listing" });
 res.json({ message: "Status updated" });
});

app.delete("/api/materials/:id", loginRequired, (req, res) => {
 const item = db.prepare("SELECT * FROM materials WHERE id=? AND owner=?")
 .get(req.params.id,req.session.user);
 if (!item) return res.status(403).json({ error: "Not your listing" });
 db.prepare("DELETE FROM materials WHERE id=? AND owner=?").run(item.id,req.session.user);
 if (item.image) {
  const file = path.join("uploads",path.basename(item.image));
  if (fs.existsSync(file)) fs.unlinkSync(file);
 }
 res.json({ message: "Deleted" });
});

app.use(express.static("public"));
app.listen(3000, () => console.log("ReBuild running on port 3000"));

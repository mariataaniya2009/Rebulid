const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const Database = require("better-sqlite3");
const path = require("path");

const app = express();
const PORT = 3000;

// Database connection
const db = new Database(
  path.join(__dirname, "rebuild.db")
);

db.pragma("journal_mode = WAL");

// Middleware
app.use(helmet());
app.use(cors({
  origin: [
    "http://localhost:5500",
    "http://127.0.0.1:5500",
    "http://localhost:5173"
  ]
}));

app.use(express.json({ limit: "20kb" }));

app.use("/api", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 120
}));

// Create database table
db.exec(`
  CREATE TABLE IF NOT EXISTS materials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    quantity TEXT DEFAULT '',
    location TEXT NOT NULL,
    description TEXT NOT NULL,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
  )
`);

const categories = [
  "Wood",
  "Electronics",
  "Fabric",
  "Plastic",
  "Paper",
  "Other"
];

// Health check
app.get("/api/health", (req, res) => {
  res.json({
    status: "Server running",
    project: "ReBuild"
  });
});

// GET: Display all materials
app.get("/api/materials", (req, res) => {
  const materials = db.prepare(`
    SELECT * FROM materials
    ORDER BY id DESC
  `).all();

  res.json({
    count: materials.length,
    materials
  });
});

// GET: Search and filter materials
app.get("/api/search", (req, res) => {
  const search = String(req.query.q || "")
    .trim().toLowerCase();

  const category = String(req.query.category || "").trim();

  let materials = db.prepare(
    "SELECT * FROM materials ORDER BY id DESC"
  ).all();

  materials = materials.filter(item => {
    const matchesSearch =
      item.name.toLowerCase().includes(search) ||
      item.description.toLowerCase().includes(search) ||
      item.location.toLowerCase().includes(search);

    const matchesCategory =
      !category ||
      category === "All" ||
      item.category === category;

    return matchesSearch && matchesCategory;
  });

  res.json(materials);
});

// GET: Display one material
app.get("/api/materials/:id", (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isInteger(id) || id < 1) {
    return res.status(400).json({
      error: "Invalid material ID"
    });
  }

  const material = db.prepare(
    "SELECT * FROM materials WHERE id = ?"
  ).get(id);

  if (!material) {
    return res.status(404).json({
      error: "Material not found"
    });
  }

  res.json(material);
});

// POST: Add a new material
app.post("/api/materials", (req, res) => {
  const {
    name,
    category,
    quantity,
    location,
    description
  } = req.body || {};

  if (
    typeof name !== "string" ||
    !name.trim() ||
    typeof category !== "string" ||
    !categories.includes(category) ||
    typeof location !== "string" ||
    !location.trim() ||
    typeof description !== "string" ||
    !description.trim()
  ) {
    return res.status(400).json({
      error: "Please provide valid required fields."
    });
  }

  const material = {
    name: name.trim().slice(0, 60),
    category,
    quantity: typeof quantity === "string"
      ? quantity.trim().slice(0, 60) : "",
    location: location.trim().slice(0, 70),
    description: description.trim().slice(0, 240)
  };

  const result = db.prepare(`
    INSERT INTO materials
    (name, category, quantity, location, description)
    VALUES
    (@name, @category, @quantity, @location, @description)
  `).run(material);

  const saved = db.prepare(
    "SELECT * FROM materials WHERE id = ?"
  ).get(Number(result.lastInsertRowid));

  res.status(201).json({
    message: "Material added successfully!",
    material: saved
  });
});

// Start server
app.listen(PORT, () => {
  console.log(
    `ReBuild backend running at http://localhost:${PORT}`
  );
});

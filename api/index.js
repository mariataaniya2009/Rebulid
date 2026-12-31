const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");
const { createClient } = require("@libsql/client");

const app = express();
const PORT = process.env.PORT || 3000;

// Vercel sits in front of the app as a proxy, so trust it for the visitor's IP
if (process.env.VERCEL) app.set("trust proxy", 1);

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

// Database connection: Turso when deployed, a local SQLite file otherwise.
// Vercel's filesystem is read-only, so a local file can't be used there.
let dbReady;

async function connect() {
  const url = process.env.TURSO_DATABASE_URL ||
    (process.env.VERCEL ? "" : "file:rebuild.db");

  if (!url) {
    const error = new Error("Database is not configured.");
    error.status = 503;
    error.expose = true;
    throw error;
  }

  const db = createClient({
    url,
    authToken: process.env.TURSO_AUTH_TOKEN
  });

  await db.execute(`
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
app.get("/api/materials", async (req, res) => {
  const db = await getDb();
  const { rows: materials } = await db.execute(
    "SELECT * FROM materials ORDER BY id DESC"
  );

  res.json({
    count: materials.length,
    materials
  });
});

// GET: Search and filter materials
app.get("/api/search", async (req, res) => {
  const search = String(req.query.q || "")
    .trim().toLowerCase();

  const category = String(req.query.category || "").trim();

  const db = await getDb();
  const { rows } = await db.execute(
    "SELECT * FROM materials ORDER BY id DESC"
  );

  const materials = rows.filter(item => {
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
app.get("/api/materials/:id", async (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isInteger(id) || id < 1) {
    return res.status(400).json({
      error: "Invalid material ID"
    });
  }

  const db = await getDb();
  const { rows: [material] } = await db.execute({
    sql: "SELECT * FROM materials WHERE id = ?",
    args: [id]
  });

  if (!material) {
    return res.status(404).json({
      error: "Material not found"
    });
  }

  res.json(material);
});

// POST: Add a new material
app.post("/api/materials", async (req, res) => {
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

  const db = await getDb();
  const { rows: [saved] } = await db.execute({
    sql: `
      INSERT INTO materials
      (name, category, quantity, location, description)
      VALUES
      (@name, @category, @quantity, @location, @description)
      RETURNING *
    `,
    args: material
  });

  res.status(201).json({
    message: "Material added successfully!",
    material: saved
  });
});

// Always answer errors as JSON, without leaking internal details
app.use((error, req, res, next) => {
  if (res.headersSent) return next(error);
  const status = error.status || 500;
  if (status >= 500) console.error(error);
  res.status(status).json({
    error: error.expose ? error.message : "Something went wrong on the server."
  });
});

// Start a server only when run directly (npm start). Vercel uses the export.
if (require.main === module) {
  app.listen(PORT, () => {
    console.log(
      `ReBuild backend running at http://localhost:${PORT}`
    );
  });
}

module.exports = app;

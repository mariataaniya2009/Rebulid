const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const { rateLimit } = require("express-rate-limit");
const { createClient } = require("@libsql/client");
const multer = require("multer");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;

// Vercel sits in front of the app as a proxy, so trust it for the visitor's IP
if (process.env.VERCEL) app.set("trust proxy", 1);

// ----------------------------------
// DATABASE AND IMAGE STORAGE
// ----------------------------------

// Turso when deployed, a local SQLite file otherwise. Photos are stored in the
// database too: Vercel's filesystem is read-only, so nothing can be saved there.
// (better-sqlite3 and an uploads folder do NOT work on Vercel.)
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
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      image_path TEXT
    )
  `);

  await db.execute(`
    CREATE TABLE IF NOT EXISTS material_images (
      id TEXT PRIMARY KEY,
      mime_type TEXT NOT NULL,
      data BLOB NOT NULL
    )
  `);

  // Tables created before photos existed don't have this column yet
  const { rows: columns } = await db.execute(
    "PRAGMA table_info(materials)"
  );

  if (!columns.some(column => column.name === "image_path")) {
    try {
      await db.execute(
        "ALTER TABLE materials ADD COLUMN image_path TEXT"
      );
    } catch (error) {
      // Another instance may have added it at the same moment
      if (!/duplicate column/i.test(error.message)) throw error;
    }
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

// ----------------------------------
// MIDDLEWARE
// ----------------------------------

const allowedOrigins = [
  "http://localhost:5500",
  "http://127.0.0.1:5500",
  "http://localhost:5173",
  "https://rebulid.vercel.app"
];

app.use(helmet({
  crossOriginResourcePolicy: {
    policy: "cross-origin"
  }
}));

// Pages on the same domain as this API always work; these are the others
app.use(cors({ origin: allowedOrigins }));

app.use(express.json({ limit: "20kb" }));

// ----------------------------------
// GET ONE PHOTO
// (before the rate limit, since one page loads many photos)
// ----------------------------------

app.get("/api/images/:id", async function(req, res) {

  const db = await getDb();

  const { rows: [image] } = await db.execute({
    sql: "SELECT mime_type, data FROM material_images WHERE id = ?",
    args: [req.params.id]
  });

  if (!image) {
    return res.status(404).json({
      error: "Image not found."
    });
  }

  // A photo never changes, so browsers and Vercel can cache it
  res.set("Cache-Control", "public, max-age=31536000, s-maxage=31536000, immutable");
  res.type(image.mime_type).send(Buffer.from(image.data));

});

app.use("/api", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 120
}));

// ----------------------------------
// MATERIAL CATEGORIES
// ----------------------------------

const categories = [
  "Wood",
  "Electronics",
  "Fabric",
  "Plastic",
  "Paper",
  "Other"
];

// ----------------------------------
// IMAGE UPLOAD CONFIGURATION
// ----------------------------------

const upload = multer({

  storage: multer.memoryStorage(),

  limits: {
    // Vercel rejects requests above 4.5 MB
    fileSize: 4 * 1024 * 1024,
    files: 1
  },

  fileFilter: function(req, file, callback) {

    const allowedTypes = [
      "image/jpeg",
      "image/png",
      "image/webp"
    ];

    if (!allowedTypes.includes(file.mimetype)) {
      return callback(
        new Error("Only JPG, PNG and WEBP images are allowed.")
      );
    }

    callback(null, true);
  }

});

// ----------------------------------
// HEALTH CHECK
// ----------------------------------

app.get("/api/health", function(req, res) {

  res.json({
    status: "Server running",
    project: "ReBuild"
  });

});

// ----------------------------------
// GET ALL MATERIALS
// ----------------------------------

app.get("/api/materials", async function(req, res) {

  try {

    const db = await getDb();

    const { rows: materials } = await db.execute(
      "SELECT * FROM materials ORDER BY id DESC"
    );

    res.json({
      count: materials.length,
      materials: materials
    });

  } catch (error) {

    console.error(error);

    res.status(500).json({
      error: "Unable to fetch materials."
    });

  }

});

// ----------------------------------
// SEARCH AND FILTER MATERIALS
// ----------------------------------

app.get("/api/search", async function(req, res) {

  try {

    const search = String(req.query.q || "")
      .trim()
      .toLowerCase();

    const category = String(
      req.query.category || "All"
    ).trim();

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
        category === "All" ||
        !category ||
        item.category === category;

      return matchesSearch && matchesCategory;

    });

    res.json(materials);

  } catch (error) {

    console.error(error);

    res.status(500).json({
      error: "Search failed."
    });

  }

});

// ----------------------------------
// GET ONE MATERIAL
// ----------------------------------

app.get("/api/materials/:id", async function(req, res) {

  const id = Number(req.params.id);

  if (!Number.isInteger(id) || id < 1) {
    return res.status(400).json({
      error: "Invalid material ID."
    });
  }

  const db = await getDb();

  const { rows: [material] } = await db.execute({
    sql: "SELECT * FROM materials WHERE id = ?",
    args: [id]
  });

  if (!material) {
    return res.status(404).json({
      error: "Material not found."
    });
  }

  res.json(material);

});

// ----------------------------------
// POST MATERIAL + PHOTO
// ----------------------------------

app.post(
  "/api/materials",
  upload.single("image"),
  async function(req, res) {

    try {

      const {
        name,
        category,
        quantity,
        location,
        description
      } = req.body || {};

      // Validate material details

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
          error: "Please enter valid material details."
        });

      }

      // Photo is compulsory

      if (!req.file) {

        return res.status(400).json({
          error: "Please take or upload a material photo."
        });

      }

      const imageId = crypto.randomUUID();

      const material = {

        name: name.trim().slice(0, 60),

        category: category,

        quantity:
          typeof quantity === "string"
            ? quantity.trim().slice(0, 60)
            : "",

        location: location.trim().slice(0, 70),

        description: description.trim().slice(0, 240),

        image_path: "/api/images/" + imageId

      };

      // Save the photo and details together: both are stored, or neither

      const db = await getDb();

      const [, { rows: [savedMaterial] }] = await db.batch([
        {
          sql: `
            INSERT INTO material_images (id, mime_type, data)
            VALUES (?, ?, ?)
          `,
          args: [imageId, req.file.mimetype, req.file.buffer]
        },
        {
          sql: `
            INSERT INTO materials
            (name, category, quantity, location, description, image_path)
            VALUES
            (@name, @category, @quantity, @location, @description, @image_path)
            RETURNING *
          `,
          args: material
        }
      ], "write");

      res.status(201).json({

        message: "Material uploaded successfully!",

        material: savedMaterial

      });

    } catch (error) {

      console.error("Upload error:", error);

      res.status(500).json({
        error: "Unable to save material."
      });

    }

  }
);

// ----------------------------------
// ERROR HANDLING
// ----------------------------------

app.use(function(error, req, res, next) {

  console.error(error);

  if (
    error instanceof multer.MulterError &&
    error.code === "LIMIT_FILE_SIZE"
  ) {

    return res.status(400).json({
      error: "Image size must be below 4 MB."
    });

  }

  if (error.message &&
      error.message.startsWith("Only JPG")) {

    return res.status(400).json({
      error: error.message
    });

  }

  if (error instanceof multer.MulterError) {

    return res.status(400).json({
      error: error.message
    });

  }

  // Don't show internal error details to visitors
  res.status(error.status || 500).json({
    error: error.expose
      ? error.message
      : "Something went wrong on the server."
  });

});

// ----------------------------------
// START SERVER
// ----------------------------------

// Only when run directly (npm start). Vercel uses the export below.
if (require.main === module) {

  app.listen(PORT, function() {

    console.log(
      "ReBuild backend running at http://localhost:" + PORT
    );

  });

}

module.exports = app;

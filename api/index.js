const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const Database = require("better-sqlite3");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;

// ----------------------------------
// DATABASE AND IMAGE STORAGE
// ----------------------------------

const dataDir = process.env.DATA_DIR || __dirname;
const uploadFolder = path.join(dataDir, "uploads");

fs.mkdirSync(uploadFolder, { recursive: true });

const db = new Database(
  path.join(dataDir, "rebuild.db")
);

db.pragma("journal_mode = WAL");

// ----------------------------------
// MIDDLEWARE
// ----------------------------------

const allowedOrigins = [
  "http://localhost:5500",
  "http://127.0.0.1:5500",
  "http://localhost:5173",
  "https://rebuild.vercel.app"
];

app.use(helmet({
  crossOriginResourcePolicy: {
    policy: "cross-origin"
  }
}));

app.use(cors({
  origin: function(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) {
      return callback(null, true);
    }

    callback(new Error("Origin not allowed"));
  }
}));

app.use(express.json({ limit: "20kb" }));

app.use("/api", rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 120
}));

// Display uploaded images
app.use("/uploads", express.static(uploadFolder));

// ----------------------------------
// DATABASE TABLE
// ----------------------------------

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

const columns = db.prepare(
  "PRAGMA table_info(materials)"
).all();

if (!columns.some(column => column.name === "image_path")) {
  db.exec(`
    ALTER TABLE materials
    ADD COLUMN image_path TEXT
  `);
}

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

const storage = multer.diskStorage({

  destination: function(req, file, callback) {
    callback(null, uploadFolder);
  },

  filename: function(req, file, callback) {

    const extensions = {
      "image/jpeg": ".jpg",
      "image/png": ".png",
      "image/webp": ".webp"
    };

    const extension = extensions[file.mimetype];

    callback(
      null,
      Date.now() + "-" +
      crypto.randomUUID() + extension
    );
  }

});

const upload = multer({

  storage: storage,

  limits: {
    fileSize: 5 * 1024 * 1024,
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

app.get("/api/materials", function(req, res) {

  try {

    const materials = db.prepare(`
      SELECT * FROM materials
      ORDER BY id DESC
    `).all();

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

app.get("/api/search", function(req, res) {

  try {

    const search = String(req.query.q || "")
      .trim()
      .toLowerCase();

    const category = String(
      req.query.category || "All"
    ).trim();

    let materials = db.prepare(`
      SELECT * FROM materials
      ORDER BY id DESC
    `).all();

    materials = materials.filter(item => {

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

app.get("/api/materials/:id", function(req, res) {

  const id = Number(req.params.id);

  if (!Number.isInteger(id) || id < 1) {
    return res.status(400).json({
      error: "Invalid material ID."
    });
  }

  const material = db.prepare(
    "SELECT * FROM materials WHERE id = ?"
  ).get(id);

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
  function(req, res) {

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

        if (req.file) {
          fs.unlink(req.file.path, () => {});
        }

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

      const imagePath =
        "/uploads/" + req.file.filename;

      const material = {

        name: name.trim().slice(0, 60),

        category: category,

        quantity:
          typeof quantity === "string"
            ? quantity.trim().slice(0, 60)
            : "",

        location: location.trim().slice(0, 70),

        description: description.trim().slice(0, 240),

        image_path: imagePath

      };

      // Save details and image path in SQLite

      const result = db.prepare(`
        INSERT INTO materials
        (
          name,
          category,
          quantity,
          location,
          description,
          image_path
        )
        VALUES
        (
          @name,
          @category,
          @quantity,
          @location,
          @description,
          @image_path
        )
      `).run(material);

      // Retrieve saved material

      const savedMaterial = db.prepare(`
        SELECT * FROM materials
        WHERE id = ?
      `).get(Number(result.lastInsertRowid));

      res.status(201).json({

        message: "Material uploaded successfully!",

        material: savedMaterial

      });

    } catch (error) {

      console.error("Upload error:", error);

      if (req.file) {
        fs.unlink(req.file.path, () => {});
      }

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
      error: "Image size must be below 5 MB."
    });

  }

  if (error.message &&
      error.message.startsWith("Only JPG")) {

    return res.status(400).json({
      error: error.message
    });

  }

  if (error.message === "Origin not allowed") {

    return res.status(403).json({
      error: error.message
    });

  }

  res.status(400).json({
    error: error.message || "Something went wrong."
  });

});

// ----------------------------------
// START SERVER
// ----------------------------------

app.listen(PORT, function() {

  console.log(
    "ReBuild backend running at http://localhost:" + PORT
  );

});

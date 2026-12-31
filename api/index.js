const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const Database = require("better-sqlite3");
const multer = require("multer");
const path = require("path");
const fs = require("fs");

const app = express();
const PORT = process.env.PORT || 3000;

// DATABASE
const db = new Database(
    path.join(__dirname, "rebuild.db")
);

db.pragma("journal_mode = WAL");

// MIDDLEWARE
app.use(helmet());
app.use(cors());
app.use(express.json());

// RATE LIMIT
app.use("/api", rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 120
}));

// CREATE UPLOADS FOLDER
const uploadFolder = path.join(__dirname, "uploads");

if (!fs.existsSync(uploadFolder)) {
    fs.mkdirSync(uploadFolder, { recursive: true });
}

// IMAGE STORAGE
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, uploadFolder);
    },

    filename: (req, file, cb) => {
        const extension = path.extname(file.originalname).toLowerCase();

        const uniqueName =
            Date.now() + "-" +
            Math.round(Math.random() * 1e9) +
            extension;

        cb(null, uniqueName);
    }
});

// IMAGE VALIDATION
const allowedTypes = [
    "image/jpeg",
    "image/png",
    "image/webp"
];

const upload = multer({
    storage: storage,

    limits: {
        fileSize: 5 * 1024 * 1024,
        files: 1
    },

    fileFilter: (req, file, cb) => {
        if (allowedTypes.includes(file.mimetype)) {
            cb(null, true);
        } else {
            cb(new Error("Only JPG, PNG and WEBP images are allowed."));
        }
    }
});

// SERVE UPLOADED IMAGES
app.use("/uploads", express.static(uploadFolder));

// DATABASE TABLE
db.exec(`
    CREATE TABLE IF NOT EXISTS materials (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT NOT NULL,
        category TEXT NOT NULL,
        quantity TEXT DEFAULT '',
        location TEXT NOT NULL,
        description TEXT NOT NULL,
        image_path TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )
`);

// ADD IMAGE COLUMN TO EXISTING DATABASE IF NEEDED
const columns = db.prepare(
    "PRAGMA table_info(materials)"
).all();

if (!columns.some(column => column.name === "image_path")) {
    db.exec(
        "ALTER TABLE materials ADD COLUMN image_path TEXT"
    );
}

// HEALTH CHECK
app.get("/api/health", (req, res) => {
    res.json({
        status: "Server running",
        project: "ReBuild"
    });
});

// GET ALL MATERIALS
app.get("/api/materials", (req, res) => {
    try {
        const materials = db.prepare(`
            SELECT * FROM materials
            ORDER BY id DESC
        `).all();

        res.json({
            count: materials.length,
            materials
        });

    } catch (error) {
        res.status(500).json({
            error: "Unable to retrieve materials"
        });
    }
});

// SEARCH MATERIALS
app.get("/api/search", (req, res) => {
    const search = String(req.query.q || "").trim();
    const category = String(req.query.category || "").trim();

    const materials = db.prepare(`
        SELECT * FROM materials
        WHERE
            (
                name LIKE ?
                OR description LIKE ?
                OR location LIKE ?
            )
            AND (? = '' OR category = ?)
        ORDER BY id DESC
    `).all(
        `%${search}%`,
        `%${search}%`,
        `%${search}%`,
        category,
        category
    );

    res.json(materials);
});

// GET ONE MATERIAL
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

// POST MATERIAL WITH PHOTO
app.post(
    "/api/materials",
    upload.single("image"),
    (req, res) => {

        try {
            const {
                name,
                category,
                quantity,
                location,
                description
            } = req.body;

            if (
                typeof name !== "string" ||
                !name.trim() ||
                typeof category !== "string" ||
                !category.trim() ||
                typeof location !== "string" ||
                !location.trim() ||
                typeof description !== "string" ||
                !description.trim()
            ) {
                if (req.file) {
                    fs.unlinkSync(req.file.path);
                }

                return res.status(400).json({
                    error: "Please fill in all required fields."
                });
            }

            if (!req.file) {
                return res.status(400).json({
                    error: "Please take or upload a material photo."
                });
            }

            const imagePath =
                "/uploads/" + req.file.filename;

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
                VALUES (?, ?, ?, ?, ?, ?)
            `).run(
                name.trim().slice(0, 60),
                category.trim().slice(0, 50),
                typeof quantity === "string"
                    ? quantity.trim().slice(0, 60)
                    : "",
                location.trim().slice(0, 100),
                description.trim().slice(0, 500),
                imagePath
            );

            res.status(201).json({
                message: "Material uploaded successfully!",
                id: result.lastInsertRowid,
                image_path: imagePath
            });

        } catch (error) {
            console.error(error);

            if (req.file && fs.existsSync(req.file.path)) {
                fs.unlinkSync(req.file.path);
            }

            res.status(500).json({
                error: "Unable to save material."
            });
        }
    }
);

// DELETE MATERIAL
app.delete("/api/materials/:id", (req, res) => {
    const id = Number(req.params.id);

    const material = db.prepare(
        "SELECT * FROM materials WHERE id = ?"
    ).get(id);

    if (!material) {
        return res.status(404).json({
            error: "Material not found"
        });
    }

    db.prepare(
        "DELETE FROM materials WHERE id = ?"
    ).run(id);

    if (material.image_path) {
        const filename = path.basename(material.image_path);
        const imageFile = path.join(uploadFolder, filename);

        if (fs.existsSync(imageFile)) {
            fs.unlinkSync(imageFile);
        }
    }

    res.json({
        message: "Material deleted successfully"
    });
});

// ERROR HANDLER
app.use((error, req, res, next) => {
    if (error instanceof multer.MulterError) {
        return res.status(400).json({
            error: error.code === "LIMIT_FILE_SIZE"
                ? "Image must be smaller than 5 MB."
                : "Image upload error."
        });
    }

    if (error) {
        return res.status(400).json({
            error: error.message || "Something went wrong."
        });
    }

    next();
});

// START SERVER
app.listen(PORT, () => {
    console.log(
        `ReBuild backend running on port ${PORT}`
    );
});

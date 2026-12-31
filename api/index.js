const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const Database = require("better-sqlite3");
const multer = require("multer");
const path = require("path");
const fs = require("fs");
const crypto = require("crypto");
const admin = require("firebase-admin");

const app = express();
const PORT = process.env.PORT || 3000;

const DATA = process.env.DATA_DIR || __dirname;
const UPLOADS = path.join(DATA, "uploads");

fs.mkdirSync(UPLOADS, { recursive: true });

// Firebase Admin authentication
if (!process.env.FIREBASE_SERVICE_ACCOUNT) {
    throw new Error("Set FIREBASE_SERVICE_ACCOUNT");
}

admin.initializeApp({
    credential: admin.credential.cert(
        JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT)
    )
});

// Database
const db = new Database(
    path.join(DATA, "rebuild.db")
);

db.pragma("journal_mode = WAL");

db.exec(`
CREATE TABLE IF NOT EXISTS materials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_uid TEXT NOT NULL,
    name TEXT NOT NULL,
    category TEXT NOT NULL,
    quantity TEXT DEFAULT '',
    price REAL NOT NULL,
    contact_phone TEXT NOT NULL,
    address TEXT NOT NULL,
    description TEXT NOT NULL,
    image_path TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'available',
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
)
`);

// Middleware
const origins = (
    process.env.FRONTEND_ORIGINS ||
    "http://localhost:5500,http://127.0.0.1:5500,http://localhost:5173,https://rebuild.vercel.app"
).split(",").map(x => x.trim());

app.use(helmet({
    crossOriginResourcePolicy: {
        policy: "cross-origin"
    }
}));

app.use(cors({
    origin(origin, callback) {
        if (!origin || origins.includes(origin)) {
            return callback(null, true);
        }
        callback(new Error("Origin not allowed by CORS"));
    }
}));

app.use(express.json({ limit: "30kb" }));

app.use("/api", rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 150
}));

app.use("/uploads", express.static(UPLOADS));

// Categories
const categories = [
    "Wood",
    "Electronics",
    "Fabric",
    "Plastic",
    "Paper",
    "Other"
];

// Image upload configuration
const extensions = {
    "image/jpeg": ".jpg",
    "image/png": ".png",
    "image/webp": ".webp"
};

const upload = multer({
    storage: multer.diskStorage({
        destination: (_req, _file, cb) => {
            cb(null, UPLOADS);
        },
        filename: (_req, file, cb) => {
            cb(
                null,
                Date.now() +
                "-" +
                crypto.randomUUID() +
                (extensions[file.mimetype] || ".img")
            );
        }
    }),

    limits: {
        fileSize: 5 * 1024 * 1024,
        files: 1
    },

    fileFilter: (_req, file, cb) => {
        if (extensions[file.mimetype]) {
            cb(null, true);
        } else {
            cb(new Error("Only JPG, PNG and WEBP photos are allowed."));
        }
    }
});

// Authentication middleware
async function auth(req, res, next) {
    try {
        const header = req.headers.authorization || "";

        if (!header.startsWith("Bearer ")) {
            return res.status(401).json({
                error: "Please log in first."
            });
        }

        req.user = await admin.auth().verifyIdToken(
            header.slice(7)
        );

        next();

    } catch (error) {
        res.status(401).json({
            error: "Login expired or invalid."
        });
    }
}

// Helpers
const str = (value, length) =>
    typeof value === "string"
        ? value.trim().slice(0, length)
        : "";

function removePhoto(photoPath) {
    if (photoPath && photoPath.startsWith("/uploads/")) {
        fs.unlink(
            path.join(UPLOADS, path.basename(photoPath)),
            () => {}
        );
    }
}

// Health check
app.get("/api/health", (_req, res) => {
    res.json({
        status: "Server running",
        project: "ReBuild"
    });
});

// Get all materials
app.get("/api/materials", (req, res) => {
    try {
        const search = str(req.query.q, 100).toLowerCase();
        const category = str(req.query.category || "All", 30);

        let materials = db.prepare(
            "SELECT * FROM materials ORDER BY id DESC"
        ).all();

        materials = materials.filter(item => {
            const matchesSearch = [
                item.name,
                item.description,
                item.address,
                item.category
            ].some(value =>
                String(value).toLowerCase().includes(search)
            );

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
            error: "Unable to fetch materials"
        });
    }
});

// Get logged-in user's materials
app.get("/api/my-materials", auth, (req, res) => {
    try {
        const materials = db.prepare(`
            SELECT * FROM materials
            WHERE owner_uid = ?
            ORDER BY id DESC
        `).all(req.user.uid);

        res.json(materials);

    } catch (error) {
        res.status(500).json({
            error: "Unable to fetch your listings"
        });
    }
});

// Get one material
app.get("/api/materials/:id", (req, res) => {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id < 1) {
        return res.status(400).json({
            error: "Invalid ID"
        });
    }

    const material = db.prepare(
        "SELECT * FROM materials WHERE id = ?"
    ).get(id);

    if (!material) {
        return res.status(404).json({
            error: "Listing not found"
        });
    }

    res.json(material);
});

// Add material with photo
app.post(
    "/api/materials",
    auth,
    upload.single("image"),
    (req, res) => {
        const file = req.file;

        try {
            const body = req.body || {};

            const name = str(body.name, 60);
            const category = str(body.category, 30);
            const quantity = str(body.quantity, 60);
            const price = Number(body.price);
            const phone = str(body.contact_phone, 25);
            const address = str(body.address, 180);
            const description = str(body.description, 500);

            if (
                !name ||
                !categories.includes(category) ||
                body.price === undefined ||
                !Number.isFinite(price) ||
                price < 0 ||
                !phone ||
                !address ||
                !description
            ) {
                if (file) removePhoto("/uploads/" + file.filename);

                return res.status(400).json({
                    error: "Enter valid material details."
                });
            }

            if (!/^[+0-9() -]{7,25}$/.test(phone)) {
                if (file) removePhoto("/uploads/" + file.filename);

                return res.status(400).json({
                    error: "Enter a valid contact number."
                });
            }

            if (!file) {
                return res.status(400).json({
                    error: "Please upload a material photo."
                });
            }

            const imagePath = "/uploads/" + file.filename;

            const result = db.prepare(`
                INSERT INTO materials (
                    owner_uid,
                    name,
                    category,
                    quantity,
                    price,
                    contact_phone,
                    address,
                    description,
                    image_path,
                    status
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'available')
            `).run(
                req.user.uid,
                name,
                category,
                quantity,
                price,
                phone,
                address,
                description,
                imagePath
            );

            const saved = db.prepare(
                "SELECT * FROM materials WHERE id = ?"
            ).get(result.lastInsertRowid);

            res.status(201).json({
                message: "Material shared successfully!",
                material: saved
            });

        } catch (error) {
            if (file) {
                removePhoto("/uploads/" + file.filename);
            }

            console.error(error);

            res.status(500).json({
                error: "Unable to save material"
            });
        }
    }
);

// Mark as SOLD or AVAILABLE
app.patch("/api/materials/:id/status", auth, (req, res) => {
    const id = Number(req.params.id);
    const status = req.body?.status;

    if (
        !Number.isInteger(id) ||
        !["available", "sold"].includes(status)
    ) {
        return res.status(400).json({
            error: "Invalid ID or status"
        });
    }

    const result = db.prepare(`
        UPDATE materials
        SET status = ?
        WHERE id = ? AND owner_uid = ?
    `).run(status, id, req.user.uid);

    if (!result.changes) {
        return res.status(404).json({
            error: "Listing not found or not yours"
        });
    }

    res.json({
        message: "Status updated successfully"
    });
});

// Delete material
app.delete("/api/materials/:id", auth, (req, res) => {
    const id = Number(req.params.id);

    if (!Number.isInteger(id) || id < 1) {
        return res.status(400).json({
            error: "Invalid ID"
        });
    }

    const material = db.prepare(`
        SELECT * FROM materials
        WHERE id = ? AND owner_uid = ?
    `).get(id, req.user.uid);

    if (!material) {
        return res.status(404).json({
            error: "Listing not found or not yours"
        });
    }

    db.prepare(`
        DELETE FROM materials
        WHERE id = ? AND owner_uid = ?
    `).run(id, req.user.uid);

    removePhoto(material.image_path);

    res.json({
        message: "Listing and photo deleted successfully"
    });
});

// Error handler
app.use((error, req, res, next) => {
    console.error(error);

    if (
        error instanceof multer.MulterError &&
        error.code === "LIMIT_FILE_SIZE"
    ) {
        return res.status(400).json({
            error: "Photo must be 5 MB or smaller"
        });
    }

    res.status(400).json({
        error: error.message || "Request failed"
    });
});

// Start server
app.listen(PORT, () => {
    console.log(
        `ReBuild backend running on port ${PORT}`
    );
});

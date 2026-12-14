const express = require("express");
const multer = require("multer");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = Number(process.env.PORT) || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "lib1234";
const GUEST_PASSWORD = process.env.GUEST_PASSWORD || "";

const DATA_DIR = path.join(__dirname, "data");
const UPLOAD_DIR = path.join(DATA_DIR, "uploads");
const DB_FILE = path.join(DATA_DIR, "books.json");

fs.mkdirSync(UPLOAD_DIR, { recursive: true });

function loadBooks() {
  try {
    const raw = fs.readFileSync(DB_FILE, "utf8");
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveBooks(books) {
  const tmp = `${DB_FILE}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(books, null, 2));
  fs.renameSync(tmp, DB_FILE);
}

function safeEqual(a = "", b = "") {
  const bufA = Buffer.from(String(a));
  const bufB = Buffer.from(String(b));
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function getAuthInfo(req) {
  const role = req.get("x-role") || req.query.role || "";
  const token = req.get("x-password") || req.query.key || "";

  if (role === "admin" && ADMIN_PASSWORD && safeEqual(token, ADMIN_PASSWORD)) {
    return { valid: true, role: "admin" };
  }

  if (role === "guest") {
    if (!GUEST_PASSWORD || safeEqual(token, GUEST_PASSWORD)) {
      return { valid: true, role: "guest" };
    }
  }

  return { valid: false, role: null };
}

function requireReader(req, res, next) {
  const auth = getAuthInfo(req);
  if (!auth.valid) {
    return res.status(401).json({ error: "Sesión no válida o acceso no autorizado." });
  }
  req.userRole = auth.role;
  next();
}

function requireAdmin(req, res, next) {
  const auth = getAuthInfo(req);
  if (!auth.valid || auth.role !== "admin") {
    return res.status(403).json({ error: "Acción permitida solo para administradores." });
  }
  next();
}

const upload = multer({
  storage: multer.diskStorage({
    destination: UPLOAD_DIR,
    filename: (req, file, cb) => cb(null, `${crypto.randomUUID()}.pdf`)
  }),
  limits: { fileSize: 50 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const isPdfMime = file.mimetype === "application/pdf";
    const isPdfExt = /\.pdf$/i.test(file.originalname);
    if (isPdfMime && isPdfExt) return cb(null, true);
    cb(new Error("Solo se permiten archivos en formato PDF."));
  }
});

const app = express();

app.use(express.json());
app.use((req, res, next) => {
  res.set("Access-Control-Allow-Origin", process.env.CORS_ORIGIN || "*");
  res.set("Access-Control-Allow-Headers", "Content-Type, x-role, x-password");
  res.set("Access-Control-Allow-Methods", "GET,POST,PATCH,DELETE,OPTIONS");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
});

app.get("/", (req, res) => {
  res.sendFile(path.join(__dirname, "index.html"));
});

app.get("/api/config", (req, res) => {
  res.json({
    guestRequiresPassword: Boolean(GUEST_PASSWORD)
  });
});

app.post("/api/login", (req, res) => {
  const { role, name, password } = req.body || {};

  if (role === "admin") {
    const cleanName = String(name || "").trim().slice(0, 60);
    if (!cleanName) {
      return res.status(400).json({ error: "Escribe el nombre del administrador." });
    }
    if (!safeEqual(password || "", ADMIN_PASSWORD)) {
      return res.status(401).json({ error: "Contraseña de administrador incorrecta." });
    }
    return res.json({ ok: true, role: "admin", name: cleanName });
  }

  if (role === "guest") {
    if (GUEST_PASSWORD && !safeEqual(password || "", GUEST_PASSWORD)) {
      return res.status(401).json({ error: "Contraseña de invitado incorrecta." });
    }
    return res.json({ ok: true, role: "guest", name: "Invitado" });
  }

  return res.status(400).json({ error: "Tipo de acceso inválido." });
});

app.get("/api/books", requireReader, (req, res) => {
  const q = String(req.query.q || "").trim().toLowerCase();
  const books = loadBooks()
    .filter((b) => `${b.title} ${b.author}`.toLowerCase().includes(q))
    .sort((a, b) => b.added - a.added)
    .map(({ file, ...publicData }) => publicData);
  res.json(books);
});

app.post("/api/books", requireAdmin, (req, res) => {
  upload.single("file")(req, res, (err) => {
    if (err) return res.status(400).json({ error: err.message });
    if (!req.file) return res.status(400).json({ error: "Selecciona un archivo PDF." });

    const cleanup = () => fs.unlink(req.file.path, () => {});
    const header = Buffer.alloc(4);

    try {
      const fd = fs.openSync(req.file.path, "r");
      fs.readSync(fd, header, 0, 4, 0);
      fs.closeSync(fd);
    } catch {
      cleanup();
      return res.status(500).json({ error: "No se pudo verificar el archivo." });
    }

    if (header.toString() !== "%PDF") {
      cleanup();
      return res.status(400).json({ error: "El archivo no es un PDF válido." });
    }

    const fallbackTitle = req.file.originalname.replace(/\.pdf$/i, "");
    const book = {
      id: path.basename(req.file.filename, ".pdf"),
      file: path.basename(req.file.filename),
      title: String(req.body.title || fallbackTitle).trim().slice(0, 200),
      author: String(req.body.author || "").trim().slice(0, 120),
      size: req.file.size,
      added: Date.now()
    };

    const books = loadBooks();
    books.push(book);
    saveBooks(books);
    res.status(201).json({ id: book.id });
  });
});

app.patch("/api/books/:id", requireAdmin, (req, res) => {
  const books = loadBooks();
  const idx = books.findIndex((b) => b.id === req.params.id);
  if (idx === -1) return res.status(404).json({ error: "Libro no encontrado." });

  const newTitle = String(req.body?.title || "").trim().slice(0, 200);
  const newAuthor = String(req.body?.author || "").trim().slice(0, 120);

  if (!newTitle) {
    return res.status(400).json({ error: "El título no puede estar vacío." });
  }

  books[idx].title = newTitle;
  books[idx].author = newAuthor;
  saveBooks(books);
  res.json({ ok: true, book: books[idx] });
});

app.get("/api/books/:id/read", requireReader, (req, res) => {
  const book = loadBooks().find((b) => b.id === req.params.id);
  if (!book) return res.status(404).json({ error: "Libro no encontrado." });

  const filePath = path.join(UPLOAD_DIR, path.basename(book.file));
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: "Archivo no disponible." });

  res.type("application/pdf");
  res.set("Content-Disposition", "inline");
  res.sendFile(filePath);
});

app.get("/api/books/:id/download", requireReader, (req, res) => {
  const book = loadBooks().find((b) => b.id === req.params.id);
  if (!book) return res.status(404).json({ error: "Libro no encontrado." });

  const filePath = path.join(UPLOAD_DIR, path.basename(book.file));
  if (!fs.existsSync(filePath)) return res.status(404).json({ error: "Archivo no disponible." });

  const cleanName = book.title.replace(/[\\/:*?"<>|]/g, "").trim() || "libro";
  res.download(filePath, `${cleanName}.pdf`);
});

app.delete("/api/books/:id", requireAdmin, (req, res) => {
  const books = loadBooks();
  const book = books.find((b) => b.id === req.params.id);
  if (!book) return res.status(404).json({ error: "Libro no encontrado." });

  fs.unlink(path.join(UPLOAD_DIR, path.basename(book.file)), () => {});
  saveBooks(books.filter((b) => b.id !== book.id));
  res.json({ ok: true });
});

const server = app.listen(PORT, "0.0.0.0", () => {
  console.log(`Biblioteca activa en: http://localhost:${PORT}`);
  console.log(`Contraseña de administrador actual: ${ADMIN_PASSWORD}`);
});

server.on("error", (err) => {
  if (err.code === "EADDRINUSE") {
    console.error(`El puerto ${PORT} ya está ocupado.`);
  } else {
    console.error("Error al iniciar el servidor:", err.message);
  }
  process.exit(1);
});
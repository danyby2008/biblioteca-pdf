const express = require("express");
const multer = require("multer");
const path = require("path");
const crypto = require("crypto");
const { createClient } = require("@supabase/supabase-js");

const PORT = Number(process.env.PORT) || 3000;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "lib1234";
const GUEST_PASSWORD = process.env.GUEST_PASSWORD || "";
const SUPABASE_URL = process.env.SUPABASE_URL;
const SUPABASE_SECRET_KEY = process.env.SUPABASE_SECRET_KEY;
const BUCKET_NAME = "pdfs";

if (!SUPABASE_URL || !SUPABASE_SECRET_KEY) {
  console.error("Faltan SUPABASE_URL o SUPABASE_SECRET_KEY en las variables de entorno.");
  process.exit(1);
}

const supabase = createClient(SUPABASE_URL, SUPABASE_SECRET_KEY);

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

function formatBook(row) {
  return {
    id: row.id,
    title: row.title,
    author: row.author || "",
    size: Number(row.size || 0),
    added: row.created_at ? new Date(row.created_at).getTime() : Date.now()
  };
}

const upload = multer({
  storage: multer.memoryStorage(),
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

app.get("/api/books", requireReader, async (req, res) => {
  const q = String(req.query.q || "").trim().toLowerCase();

  try {
    const { data, error } = await supabase
      .from("books")
      .select("id, title, author, size, created_at")
      .order("created_at", { ascending: false });

    if (error) {
      console.error("Error Supabase en GET /api/books:", error);
      return res.status(500).json({ error: error.message || "No se pudieron cargar los libros." });
    }

    const books = (data || [])
      .map(formatBook)
      .filter((b) => `${b.title} ${b.author}`.toLowerCase().includes(q));

    res.json(books);
  } catch (err) {
    console.error("Excepción en GET /api/books:", err);
    res.status(500).json({ error: "Error interno al consultar la base de datos." });
  }
});

app.post("/api/books", requireAdmin, (req, res) => {
  upload.single("file")(req, res, async (err) => {
    if (err) return res.status(400).json({ error: err.message });
    if (!req.file || !req.file.buffer) {
      return res.status(400).json({ error: "Selecciona un archivo PDF." });
    }

    const header = req.file.buffer.subarray(0, 4).toString();
    if (header !== "%PDF") {
      return res.status(400).json({ error: "El archivo no es un PDF válido." });
    }

    const id = crypto.randomUUID();
    const filePath = `${id}.pdf`;

    const { error: uploadError } = await supabase.storage
      .from(BUCKET_NAME)
      .upload(filePath, req.file.buffer, {
        contentType: "application/pdf",
        upsert: false
      });

    if (uploadError) {
      console.error("Error Supabase Storage al subir:", uploadError);
      return res.status(500).json({ error: "No se pudo subir el PDF al almacenamiento." });
    }

    const { data: publicUrlData } = supabase.storage
      .from(BUCKET_NAME)
      .getPublicUrl(filePath);

    const fallbackTitle = req.file.originalname.replace(/\.pdf$/i, "");
    const title = String(req.body.title || fallbackTitle).trim().slice(0, 200);
    const author = String(req.body.author || "").trim().slice(0, 120);

    const { error: insertError } = await supabase.from("books").insert({
      id,
      title: title || "Sin título",
      author,
      file_path: filePath,
      file_url: publicUrlData?.publicUrl || "",
      size: req.file.size
    });

    if (insertError) {
      console.error("Error Supabase al insertar libro:", insertError);
      await supabase.storage.from(BUCKET_NAME).remove([filePath]);
      return res.status(500).json({ error: "No se pudo guardar el registro del libro." });
    }

    res.status(201).json({ id });
  });
});

app.patch("/api/books/:id", requireAdmin, async (req, res) => {
  const newTitle = String(req.body?.title || "").trim().slice(0, 200);
  const newAuthor = String(req.body?.author || "").trim().slice(0, 120);

  if (!newTitle) {
    return res.status(400).json({ error: "El título no puede estar vacío." });
  }

  const { data, error } = await supabase
    .from("books")
    .update({ title: newTitle, author: newAuthor })
    .eq("id", req.params.id)
    .select("id, title, author, size, created_at")
    .single();

  if (error || !data) {
    return res.status(404).json({ error: "Libro no encontrado." });
  }

  res.json({ ok: true, book: formatBook(data) });
});

app.get("/api/books/:id/read", requireReader, async (req, res) => {
  const { data: book, error } = await supabase
    .from("books")
    .select("id, file_path")
    .eq("id", req.params.id)
    .single();

  if (error || !book) {
    return res.status(404).json({ error: "Libro no encontrado." });
  }

  const { data: fileBlob, error: downloadError } = await supabase.storage
    .from(BUCKET_NAME)
    .download(book.file_path);

  if (downloadError || !fileBlob) {
    return res.status(404).json({ error: "Archivo no disponible." });
  }

  const buffer = Buffer.from(await fileBlob.arrayBuffer());
  res.type("application/pdf");
  res.set("Content-Disposition", "inline");
  res.send(buffer);
});

app.get("/api/books/:id/download", requireReader, async (req, res) => {
  const { data: book, error } = await supabase
    .from("books")
    .select("id, title, file_path")
    .eq("id", req.params.id)
    .single();

  if (error || !book) {
    return res.status(404).json({ error: "Libro no encontrado." });
  }

  const { data: fileBlob, error: downloadError } = await supabase.storage
    .from(BUCKET_NAME)
    .download(book.file_path);

  if (downloadError || !fileBlob) {
    return res.status(404).json({ error: "Archivo no disponible." });
  }

  const buffer = Buffer.from(await fileBlob.arrayBuffer());
  const cleanName = String(book.title || "libro").replace(/[\\/:*?"<>|]/g, "").trim() || "libro";
  res.type("application/pdf");
  res.set("Content-Disposition", `attachment; filename="${cleanName}.pdf"`);
  res.send(buffer);
});

app.delete("/api/books/:id", requireAdmin, async (req, res) => {
  const { data: book, error } = await supabase
    .from("books")
    .select("id, file_path")
    .eq("id", req.params.id)
    .single();

  if (error || !book) {
    return res.status(404).json({ error: "Libro no encontrado." });
  }

  await supabase.storage.from(BUCKET_NAME).remove([book.file_path]);

  const { error: deleteError } = await supabase
    .from("books")
    .delete()
    .eq("id", req.params.id);

  if (deleteError) {
    return res.status(500).json({ error: "No se pudo eliminar el libro." });
  }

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

# Biblioteca de libros PDF

## Instalar y ejecutar
    npm install
    UPLOAD_PASSWORD=clave-subir ADMIN_PASSWORD=clave-admin npm start

Abre http://localhost:3000

- `UPLOAD_PASSWORD`: si la defines, se pide para subir libros.
- `ADMIN_PASSWORD`: necesaria para borrar libros (sin ella, borrar queda deshabilitado).
- Los PDF y el catálogo se guardan en la carpeta `data/`. Haz copias de seguridad de ella.

Sube solo libros de dominio público, propios o con permiso del autor.

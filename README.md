# Sistema Web de Control Financiero y Cuotas de Asociación

Node.js + Express 5 + PostgreSQL · Frontend HTML/CSS/JS en `public/` · Autenticación JWT + BCrypt · RBAC (ADMIN / MIEMBRO)

## Puesta en marcha
1. `npm install`
2. Copia `.env.example` a `.env` y pon tu contraseña de PostgreSQL y un `JWT_SECRET` propio.
3. Crea la BD y carga el esquema + datos de prueba:
   ```
   createdb -U postgres control_asociacion
   psql -U postgres -d control_asociacion -f database.sql
   ```
4. `npm start` → http://localhost:3000

Usuarios semilla (contraseña `123456`): `admin@asociacion.org` (ADMIN) · `ana.lopez@asociacion.org` y `carlos.mendoza@asociacion.org` (MIEMBRO).

## Pruebas (entregable 3)
Con la BD recién sembrada y el servidor corriendo: `npm test` → imprime resultados y genera `MATRIZ_PRUEBAS.md`.
Para repetirlas, vuelve a ejecutar `database.sql`.

## Estructura
- `database.sql` — DDL, restricciones CHECK, triggers de inmutabilidad/cuadre, seeders
- `server.js` — API REST (capa de negocio y seguridad)
- `public/` — presentación (login, panel admin, portal del miembro)
- `tests/pruebas.js` — pruebas automáticas de seguridad y cuadre financiero

## Endpoints
| Método | Ruta | Rol |
|---|---|---|
| POST | `/api/login` | público |
| GET | `/api/miembro/estado-cuenta` | autenticado (siempre devuelve SOLO lo del token) |
| GET | `/api/admin/resumen` | ADMIN |
| GET/POST | `/api/admin/miembros` · PATCH `/api/admin/miembros/:id` | ADMIN |
| GET/POST | `/api/admin/cargos` | ADMIN |
| POST | `/api/admin/pagos` (abono simple o recibo con varias `aplicaciones`) | ADMIN |
| GET/POST | `/api/admin/egresos` | ADMIN |
| GET | `/api/admin/corte-caja?fecha_inicio=&fecha_fin=` | ADMIN |
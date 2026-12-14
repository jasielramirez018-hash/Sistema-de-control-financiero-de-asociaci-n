require('dotenv').config();
const express = require('express');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const path = require('path');

if (!process.env.JWT_SECRET) {
  console.error('Falta JWT_SECRET en el archivo .env');
  process.exit(1);
}

const app = express();
if (process.env.CORS_ORIGIN) app.use(cors({ origin: process.env.CORS_ORIGIN.split(',') }));
app.use(express.json({ limit: '100kb' }));
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});
app.use(express.static(path.join(__dirname, 'public')));
const pool = new Pool({
  host: process.env.DB_HOST,
  port: process.env.DB_PORT,
  user: process.env.DB_USER,
  password: process.env.DB_PASSWORD,
  database: process.env.DB_NAME,
  options: `-c timezone=${process.env.DB_TIMEZONE || 'America/Mazatlan'}`,
});


class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}
const bad = (msg) => new HttpError(400, msg);

async function conTransaccion(fn) {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const out = await fn(client);
    await client.query('COMMIT');
    return out;
  } catch (err) {
    await client.query('ROLLBACK');
    throw err;
  } finally {
    client.release();
  }
}

// Valida y convierte un monto a número, asegurando que sea positivo y con máximo 2 decimales
function parseMonto(valor, campo = 'monto') {
  const s = String(valor ?? '').trim();
  if (!/^\d+(\.\d{1,2})?$/.test(s)) throw bad(`${campo} inválido: debe ser un número positivo con máximo 2 decimales`);
  const n = Number(s);
  if (!(n > 0) || n > 99999999.99) throw bad(`${campo} fuera de rango`);
  return n;
}
const texto = (v, campo, max) => {
  const s = String(v ?? '').trim();
  if (!s) throw bad(`${campo} es obligatorio`);
  if (s.length > max) throw bad(`${campo} excede ${max} caracteres`);
  return s;
};
const esFecha = (s) => /^\d{4}-\d{2}-\d{2}$/.test(s) && !Number.isNaN(Date.parse(s)) && new Date(s).toISOString().slice(0, 10) === s;


const intentos = new Map();
function limitarLogin(req, res, next) {
  const k = `${req.ip}|${String(req.body?.correo || '').toLowerCase()}`;
  const ahora = Date.now();
  const reg = (intentos.get(k) || []).filter((t) => ahora - t < 15 * 60 * 1000);
  if (reg.length >= 10) return res.status(429).json({ error: 'Demasiados intentos. Intenta más tarde.' });
  reg.push(ahora);
  intentos.set(k, reg);
  req.claveIntentos = k;
  next();
}

//MIDDLEWARES
async function autenticar(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Token no proporcionado' });
  }
  let payload;
  try {
    payload = jwt.verify(authHeader.split(' ')[1], process.env.JWT_SECRET);
  } catch {
    return res.status(401).json({ error: 'Token inválido o expirado' });
  }
  // El rol y el estatus se toman de la bd 
  const r = await pool.query('SELECT id_usuario, rol, nombre_completo FROM usuarios WHERE id_usuario = $1 AND activo = TRUE', [payload.id_usuario]);
  if (r.rows.length === 0) return res.status(401).json({ error: 'Usuario inactivo o inexistente' });
  req.user = { id_usuario: r.rows[0].id_usuario, rol: r.rows[0].rol, nombre: r.rows[0].nombre_completo };
  next();
}

function soloAdmin(req, res, next) {
  if (req.user.rol !== 'ADMIN') {
    return res.status(403).json({ error: 'Acceso denegado: requiere rol ADMIN' });
  }
  next();
}


app.post('/api/login', limitarLogin, async (req, res) => {
  const correo = String(req.body?.correo || '').trim().toLowerCase();
  const password = String(req.body?.password || '');
  const result = await pool.query('SELECT * FROM usuarios WHERE lower(correo) = $1 AND activo = TRUE', [correo]);
  if (result.rows.length === 0) return res.status(401).json({ error: 'Credenciales inválidas' });

  const user = result.rows[0];
  const valido = await bcrypt.compare(password, user.password_hash);
  if (!valido) return res.status(401).json({ error: 'Credenciales inválidas' });
  intentos.delete(req.claveIntentos);

  const token = jwt.sign(
    { id_usuario: user.id_usuario, rol: user.rol, nombre: user.nombre_completo },
    process.env.JWT_SECRET,
    { expiresIn: '8h' }
  );
  res.json({
    token,
    usuario: {
      id_usuario: user.id_usuario,
      numero_socio: user.numero_socio,
      nombre_completo: user.nombre_completo,
      correo: user.correo,
      rol: user.rol,
    },
  });
});

// portal de miembros: estado de cuenta, cargos y pagoss y  no existe ningún parametro que permita pedir datos de otro socio
app.get('/api/miembro/estado-cuenta', autenticar, async (req, res) => {
  const idUsuario = req.user.id_usuario;
  const cargos = await pool.query(
    'SELECT * FROM cargos WHERE id_usuario = $1 ORDER BY fecha_emision DESC, id_cargo DESC',
    [idUsuario]
  );
  const pagos = await pool.query(
    `SELECT p.id_pago, p.fecha_pago, p.monto_total_recibido, p.metodo_pago, p.referencia,
            c.concepto, dp.monto_abonado
     FROM pagos p
     JOIN detalle_pagos dp ON p.id_pago = dp.id_pago
     JOIN cargos c ON dp.id_cargo = c.id_cargo
     WHERE p.id_usuario = $1
     ORDER BY p.fecha_pago DESC, p.id_pago DESC`,
    [idUsuario]
  );
  const saldo = await pool.query('SELECT COALESCE(SUM(saldo_pendiente), 0) AS total FROM cargos WHERE id_usuario = $1', [idUsuario]);
  res.json({ saldo_pendiente_total: saldo.rows[0].total, cargos: cargos.rows, pagos: pagos.rows });
});

app.get('/api/admin/resumen', autenticar, soloAdmin, async (req, res) => {
  const r = await pool.query(
    `SELECT t.recaudado, t.gastado, (t.recaudado - t.gastado) AS neto, t.por_cobrar
     FROM (SELECT (SELECT COALESCE(SUM(monto_total_recibido), 0) FROM pagos) AS recaudado,
                  (SELECT COALESCE(SUM(monto), 0) FROM egresos) AS gastado,
                  (SELECT COALESCE(SUM(saldo_pendiente), 0) FROM cargos) AS por_cobrar) t`
  );
  const x = r.rows[0];
  res.json({ total_recaudado: x.recaudado, total_gastado: x.gastado, saldo_neto: x.neto, total_por_cobrar: x.por_cobrar });
});

app.get('/api/admin/miembros', autenticar, soloAdmin, async (req, res) => {
  const result = await pool.query(
    'SELECT id_usuario, numero_socio, nombre_completo, correo, rol, cuota_mensual_base, activo FROM usuarios ORDER BY id_usuario'
  );
  res.json(result.rows);
});

app.post('/api/admin/miembros', autenticar, soloAdmin, async (req, res) => {
  const { numero_socio, nombre_completo, correo, password, cuota_mensual_base } = req.body;
  const nombre = texto(nombre_completo, 'Nombre completo', 120);
  const mail = texto(correo, 'Correo', 100).toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(mail)) throw bad('Correo con formato inválido');
  if (String(password || '').length < 6) throw bad('La contraseña debe tener al menos 6 caracteres');
  const cuota = cuota_mensual_base === '' || cuota_mensual_base == null ? 0 : Number(cuota_mensual_base);
  if (!Number.isFinite(cuota) || cuota < 0) throw bad('Cuota mensual base inválida');
  const socio = String(numero_socio || '').trim() || null;

  const hash = await bcrypt.hash(password, 10);
  const result = await pool.query(
    `INSERT INTO usuarios (numero_socio, nombre_completo, correo, password_hash, rol, cuota_mensual_base)
     VALUES ($1, $2, $3, $4, 'MIEMBRO', $5) RETURNING id_usuario, numero_socio, nombre_completo, correo`,
    [socio, nombre, mail, hash, cuota]
  );
  res.status(201).json(result.rows[0]);
});

// Edicion y baja logica de un socio solo los mienbro  nunca se borra fisicamente
app.patch('/api/admin/miembros/:id', autenticar, soloAdmin, async (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) throw bad('Id inválido');
  const sets = [];
  const vals = [];
  const add = (col, v) => { vals.push(v); sets.push(`${col} = $${vals.length}`); };
  const b = req.body;

  if (b.nombre_completo !== undefined) add('nombre_completo', texto(b.nombre_completo, 'Nombre completo', 120));
  if (b.numero_socio !== undefined) add('numero_socio', String(b.numero_socio).trim() || null);
  if (b.correo !== undefined) {
    const mail = texto(b.correo, 'Correo', 100).toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(mail)) throw bad('Correo con formato inválido');
    add('correo', mail);
  }
  if (b.cuota_mensual_base !== undefined) {
    const c = Number(b.cuota_mensual_base);
    if (!Number.isFinite(c) || c < 0) throw bad('Cuota mensual base inválida');
    add('cuota_mensual_base', c);
  }
  if (b.activo !== undefined) add('activo', Boolean(b.activo));
  if (b.password !== undefined && b.password !== '') {
    if (String(b.password).length < 6) throw bad('La contraseña debe tener al menos 6 caracteres');
    add('password_hash', await bcrypt.hash(String(b.password), 10));
  }
  if (sets.length === 0) throw bad('Nada que actualizar');

  vals.push(id);
  const r = await pool.query(
    `UPDATE usuarios SET ${sets.join(', ')} WHERE id_usuario = $${vals.length} AND rol = 'MIEMBRO'
     RETURNING id_usuario, numero_socio, nombre_completo, correo, cuota_mensual_base, activo`,
    vals
  );
  if (r.rows.length === 0) throw new HttpError(404, 'Miembro no encontrado');
  res.json(r.rows[0]);
});

app.get('/api/admin/cargos', autenticar, soloAdmin, async (req, res) => {
  const result = await pool.query(
    `SELECT c.*, u.nombre_completo, u.numero_socio
     FROM cargos c JOIN usuarios u ON c.id_usuario = u.id_usuario
     ORDER BY c.id_cargo DESC`
  );
  res.json(result.rows);
});

app.post('/api/admin/cargos', autenticar, soloAdmin, async (req, res) => {
  const { id_usuario, tipo_cargo, concepto, periodo_mes, periodo_anio, monto_total, fecha_vencimiento, aplicar_todos } = req.body;
  if (!['CUOTA_MENSUAL', 'EXTRAORDINARIO'].includes(tipo_cargo)) throw bad('tipo_cargo inválido');
  const desc = texto(concepto, 'Concepto', 150);
  const esCuota = tipo_cargo === 'CUOTA_MENSUAL';

  let mes = null;
  let anio = null;
  if (esCuota) {
    mes = Number(periodo_mes);
    anio = Number(periodo_anio);
    if (!Number.isInteger(mes) || mes < 1 || mes > 12) throw bad('Mes inválido (1-12)');
    if (!Number.isInteger(anio) || anio < 2000 || anio > 2100) throw bad('Año inválido');
  }
  if (fecha_vencimiento && !esFecha(fecha_vencimiento)) throw bad('fecha_vencimiento inválida (YYYY-MM-DD)');
  const montoFijo = monto_total === '' || monto_total == null ? null : parseMonto(monto_total, 'Monto');
  if (!esCuota && montoFijo === null) throw bad('Un cargo extraordinario requiere monto');

  const resultado = await conTransaccion(async (client) => {
    let socios;
    if (aplicar_todos) {
      socios = (await client.query("SELECT id_usuario, cuota_mensual_base FROM usuarios WHERE rol = 'MIEMBRO' AND activo = TRUE")).rows;
    } else {
      const idU = Number(id_usuario);
      if (!Number.isInteger(idU)) throw bad('Selecciona un socio');
      socios = (await client.query("SELECT id_usuario, cuota_mensual_base FROM usuarios WHERE id_usuario = $1 AND rol = 'MIEMBRO' AND activo = TRUE", [idU])).rows;
      if (socios.length === 0) throw new HttpError(404, 'Socio no encontrado o inactivo');
    }

    let creados = 0;
    let omitidos = 0;
    for (const s of socios) {
      const monto = montoFijo ?? Number(s.cuota_mensual_base);
      if (!(monto > 0)) { omitidos++; continue; } // socio sin cuota base definida
      const r = await client.query(
        `INSERT INTO cargos (id_usuario, tipo_cargo, concepto, periodo_mes, periodo_anio, monto_total, monto_pagado, saldo_pendiente, estatus, fecha_vencimiento)
         VALUES ($1, $2, $3, $4, $5, $6, 0, $6, 'PENDIENTE', $7)
         ON CONFLICT (id_usuario, periodo_anio, periodo_mes) WHERE tipo_cargo = 'CUOTA_MENSUAL' DO NOTHING`,
        [s.id_usuario, tipo_cargo, desc, mes, anio, monto, fecha_vencimiento || null]
      );
      if (r.rowCount === 1) creados++; else omitidos++; //omitido = esa cuota del periodo ya existia
    }
    return { creados, omitidos };
  });

  if (resultado.creados === 0) throw bad('No se generó ningún cargo (la cuota del periodo ya existe o el socio no tiene cuota base)');
  res.status(201).json({ mensaje: 'Cargo(s) generado(s) correctamente', ...resultado });
});

// Acepta un abono simple { id_cargo, monto_abonado } o un recibo que reparte el dinero entre varios cargos del mismo socio: { aplicaciones: [{ id_cargo, monto_abonado }, ...] }
app.post('/api/admin/pagos', autenticar, soloAdmin, async (req, res) => {
  const { id_cargo, monto_abonado, aplicaciones, metodo_pago, referencia } = req.body;
  if (!['EFECTIVO', 'TRANSFERENCIA', 'TARJETA'].includes(metodo_pago)) throw bad('Método de pago inválido');
  const ref = referencia ? String(referencia).trim().slice(0, 80) : null;

  const apps = Array.isArray(aplicaciones) && aplicaciones.length ? aplicaciones : [{ id_cargo, monto_abonado }];
  const lista = apps.map((a) => {
    const id = Number(a.id_cargo);
    if (!Number.isInteger(id)) throw bad('Cargo inválido');
    return { id_cargo: id, abono: parseMonto(a.monto_abonado, 'El abono') };
  });
  if (new Set(lista.map((a) => a.id_cargo)).size !== lista.length) throw bad('Un cargo no puede repetirse en el mismo recibo');
  const total = lista.reduce((acc, a) => acc + Math.round(a.abono * 100), 0) / 100;

  const out = await conTransaccion(async (client) => {
    // bloqueo de filas en orden para evitar deadlocks
    const ids = lista.map((a) => a.id_cargo).sort((a, b) => a - b);
    const cargos = (await client.query('SELECT * FROM cargos WHERE id_cargo = ANY($1::int[]) ORDER BY id_cargo FOR UPDATE', [ids])).rows;
    if (cargos.length !== ids.length) throw new HttpError(404, 'Cargo no encontrado');
    const idUsuario = cargos[0].id_usuario;
    if (cargos.some((c) => c.id_usuario !== idUsuario)) throw bad('Todos los cargos de un recibo deben ser del mismo socio');

    for (const a of lista) {
      const c = cargos.find((x) => x.id_cargo === a.id_cargo);
      const saldoCent = Math.round(Number(c.saldo_pendiente) * 100);
      if (Math.round(a.abono * 100) > saldoCent) {
        throw bad(`El abono al cargo #${c.id_cargo} no puede exceder el saldo pendiente ($${(saldoCent / 100).toFixed(2)})`);
      }
    }

    const pago = (await client.query(
      `INSERT INTO pagos (id_usuario, registrado_por, monto_total_recibido, metodo_pago, referencia)
       VALUES ($1, $2, $3, $4, $5) RETURNING id_pago, fecha_pago`,
      [idUsuario, req.user.id_usuario, total, metodo_pago, ref]
    )).rows[0];

    const resultado = [];
    for (const a of lista) {
      await client.query('INSERT INTO detalle_pagos (id_pago, id_cargo, monto_abonado) VALUES ($1, $2, $3)', [pago.id_pago, a.id_cargo, a.abono]);
      // se hace en NUMERIC de postgre exacta no con floats del  javaScript
      const u = await client.query(
        `UPDATE cargos SET
           monto_pagado = monto_pagado + $1::numeric,
           saldo_pendiente = monto_total - (monto_pagado + $1::numeric),
           estatus = CASE WHEN monto_pagado + $1::numeric = monto_total
                          THEN 'LIQUIDADO'::estatus_cargo ELSE 'PARCIAL'::estatus_cargo END
         WHERE id_cargo = $2
         RETURNING id_cargo, estatus, monto_pagado, saldo_pendiente`,
        [a.abono, a.id_cargo]
      );
      resultado.push(u.rows[0]);
    }
    return { id_pago: pago.id_pago, fecha_pago: pago.fecha_pago, cargos: resultado };
  });

  const unico = out.cargos[0];
  res.status(201).json({
    mensaje: 'Abono registrado',
    id_pago: out.id_pago,
    fecha_pago: out.fecha_pago,
    estatus: unico.estatus,
    saldo_pendiente: unico.saldo_pendiente,
    cargos: out.cargos,
  });
});

app.get('/api/admin/egresos', autenticar, soloAdmin, async (req, res) => {
  const result = await pool.query('SELECT * FROM egresos ORDER BY fecha_egreso DESC, id_egreso DESC');
  res.json(result.rows);
});

app.post('/api/admin/egresos', autenticar, soloAdmin, async (req, res) => {
  const concepto = texto(req.body.concepto, 'Concepto', 150);
  const categoria = texto(req.body.categoria, 'Categoría', 60);
  const monto = parseMonto(req.body.monto, 'Monto');
  const ref = req.body.comprobante_ref ? String(req.body.comprobante_ref).trim().slice(0, 100) : null;

  const egreso = await conTransaccion(async (client) =>
    (await client.query(
      `INSERT INTO egresos (registrado_por, concepto, categoria, monto, comprobante_ref)
       VALUES ($1, $2, $3, $4, $5) RETURNING *`,
      [req.user.id_usuario, concepto, categoria, monto, ref]
    )).rows[0]
  );
  res.status(201).json(egreso);
});

//corte de caja por rango de fechas y Día y día calendario en la zona horaria configurada del DB_TIMEZONE y  se usan rangos de inicio, fin +  1día en lugar de ::date para que los indices por fecha si se aprovechen
app.get('/api/admin/corte-caja', autenticar, soloAdmin, async (req, res) => {
  const { fecha_inicio, fecha_fin } = req.query;
  if (!fecha_inicio || !fecha_fin) throw bad('Debes indicar fecha_inicio y fecha_fin (YYYY-MM-DD)');
  if (!esFecha(fecha_inicio) || !esFecha(fecha_fin)) throw bad('Formato de fecha inválido (YYYY-MM-DD)');
  if (fecha_inicio > fecha_fin) throw bad('fecha_inicio no puede ser posterior a fecha_fin');

  const totalesRes = await pool.query(
    `WITH ing AS (
        SELECT COALESCE(SUM(monto_total_recibido) FILTER (WHERE fecha_pago <  $1::date), 0) AS previo,
               COALESCE(SUM(monto_total_recibido) FILTER (WHERE fecha_pago >= $1::date AND fecha_pago < $2::date + 1), 0) AS periodo
        FROM pagos
     ), egr AS (
        SELECT COALESCE(SUM(monto) FILTER (WHERE fecha_egreso <  $1::date), 0) AS previo,
               COALESCE(SUM(monto) FILTER (WHERE fecha_egreso >= $1::date AND fecha_egreso < $2::date + 1), 0) AS periodo
        FROM egresos
     )
     SELECT (ing.previo - egr.previo)                            AS saldo_inicial_corte,
            ing.periodo                                          AS total_ingresos,
            egr.periodo                                          AS total_egresos,
            (ing.periodo - egr.periodo)                          AS balance_neto_periodo,
            (ing.previo - egr.previo + ing.periodo - egr.periodo) AS saldo_final_caja
     FROM ing, egr`,
    [fecha_inicio, fecha_fin]
  );

  const detalleIngresos = await pool.query(
    `SELECT p.id_pago, p.fecha_pago, u.nombre_completo AS miembro, c.concepto, p.metodo_pago, p.referencia, dp.monto_abonado
     FROM pagos p
     JOIN usuarios u ON p.id_usuario = u.id_usuario
     JOIN detalle_pagos dp ON p.id_pago = dp.id_pago
     JOIN cargos c ON dp.id_cargo = c.id_cargo
     WHERE p.fecha_pago >= $1::date AND p.fecha_pago < $2::date + 1
     ORDER BY p.fecha_pago ASC, p.id_pago ASC`,
    [fecha_inicio, fecha_fin]
  );

  const detalleEgresos = await pool.query(
    `SELECT id_egreso, fecha_egreso, concepto, categoria, monto, comprobante_ref
     FROM egresos
     WHERE fecha_egreso >= $1::date AND fecha_egreso < $2::date + 1
     ORDER BY fecha_egreso ASC, id_egreso ASC`,
    [fecha_inicio, fecha_fin]
  );

  res.json({
    rango: { fecha_inicio, fecha_fin },
    resumen: totalesRes.rows[0],
    ingresos: detalleIngresos.rows,
    egresos: detalleEgresos.rows,
  });
});

//MANEJO DE ERRORES
app.use('/api', (req, res) => res.status(404).json({ error: 'Ruta no encontrada' }));

app.use((err, req, res, next) => {
  if (err instanceof HttpError) return res.status(err.status).json({ error: err.message });
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'JSON inválido' });
  if (err.code === '23505') return res.status(409).json({ error: 'Ya existe un registro con ese correo o número de socio' });
  if (['23514', '23502', '22P02', '22003'].includes(err.code)) return res.status(400).json({ error: 'Datos inválidos' });
  console.error(err);
  res.status(500).json({ error: 'Error interno del servidor' });
});

const PORT = process.env.PORT || 3000;
if (require.main === module) {
  app.listen(PORT, () => console.log(`Servidor corriendo en http://localhost:${PORT}`));
}
module.exports = { app, pool };
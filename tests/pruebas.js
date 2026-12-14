require('dotenv').config();
const fs = require('fs');
const path = require('path');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');

const BASE = process.env.BASE_URL || `http://localhost:${process.env.PORT || 3000}`;
const TZ = process.env.DB_TIMEZONE || 'America/Mazatlan';
const pool = new Pool({
  host: process.env.DB_HOST, port: process.env.DB_PORT, user: process.env.DB_USER,
  password: process.env.DB_PASSWORD, database: process.env.DB_NAME, options: `-c timezone=${TZ}`,
});

async function http(method, url, { token, body } = {}) {
  const res = await fetch(BASE + url, {
    method,
    headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try { data = await res.json(); } catch { /* sin cuerpo */ }
  return { status: res.status, data };
}
const login = async (correo, password = '123456') => (await http('POST', '/api/login', { body: { correo, password } })).data?.token;
const q = async (sql, params) => (await pool.query(sql, params)).rows;
const c100 = (x) => Math.round(Number(x) * 100);
const money = (x) => Number(x).toFixed(2);
function assert(cond, msg) { if (!cond) throw new Error(msg); }
function igual(obtenido, esperado, etiqueta) {
  assert(c100(obtenido) === c100(esperado), `${etiqueta}: esperado ${money(esperado)} y se obtuvo ${money(obtenido)}`);
}

const tests = [];
const T = (id, categoria, prueba, esperado, fn, opts = {}) => tests.push({ id, categoria, prueba, esperado, fn, ...opts });

let admin, ana, carlos, fresca;
const sello = Date.now();
const estado = {}; // datos compartidos entre pruebas

// =====================================================================
// CORTE DE CAJA — con la semilla intacta (se ejecutan primero)
// =====================================================================
T('C-01', 'Corte de caja', 'Corte dic-2026 con datos semilla (cuadre exacto a mano)',
  'Saldo inicial 350.00 · Ingresos 550.00 · Egresos 300.00 · Neto 250.00 · Saldo final 600.00',
  async () => {
    const r = await http('GET', '/api/admin/corte-caja?fecha_inicio=2026-12-01&fecha_fin=2026-12-31', { token: admin });
    assert(r.status === 200, `HTTP ${r.status}`);
    const s = r.data.resumen;
    igual(s.saldo_inicial_corte, 350, 'saldo inicial'); igual(s.total_ingresos, 550, 'ingresos');
    igual(s.total_egresos, 300, 'egresos'); igual(s.balance_neto_periodo, 250, 'neto'); igual(s.saldo_final_caja, 600, 'saldo final');
    assert(r.data.ingresos.length === 2 && r.data.egresos.length === 1, 'desglose: se esperaban 2 ingresos y 1 egreso');
    return `Inicial ${money(s.saldo_inicial_corte)} + Ingresos ${money(s.total_ingresos)} − Egresos ${money(s.total_egresos)} = Final ${money(s.saldo_final_caja)}`;
  }, { soloSemilla: true });

T('C-02', 'Corte de caja', 'Continuidad entre cortes consecutivos (nov → dic)',
  'Saldo final de noviembre = saldo inicial de diciembre (350.00)',
  async () => {
    const nov = (await http('GET', '/api/admin/corte-caja?fecha_inicio=2026-11-01&fecha_fin=2026-11-30', { token: admin })).data.resumen;
    const dic = (await http('GET', '/api/admin/corte-caja?fecha_inicio=2026-12-01&fecha_fin=2026-12-31', { token: admin })).data.resumen;
    igual(nov.saldo_inicial_corte, 0, 'nov inicial'); igual(nov.total_ingresos, 500, 'nov ingresos');
    igual(nov.total_egresos, 150, 'nov egresos'); igual(nov.saldo_final_caja, 350, 'nov final');
    igual(dic.saldo_inicial_corte, nov.saldo_final_caja, 'dic inicial vs nov final');
    return `Nov final ${money(nov.saldo_final_caja)} = Dic inicial ${money(dic.saldo_inicial_corte)}`;
  }, { soloSemilla: true });

T('C-03', 'Corte de caja', 'Rangos de un solo día y bordes de fecha (zona horaria America/Mazatlan)',
  '03-dic: ingresos 200.00 · 04-dic: egresos 300.00 · 05-dic: ingresos 350.00 · 01/02-dic: sin movimientos',
  async () => {
    const dia = async (d) => (await http('GET', `/api/admin/corte-caja?fecha_inicio=${d}&fecha_fin=${d}`, { token: admin })).data.resumen;
    const d3 = await dia('2026-12-03'); const d4 = await dia('2026-12-04'); const d5 = await dia('2026-12-05'); const d2 = await dia('2026-12-02');
    igual(d3.total_ingresos, 200, '03-dic ingresos'); igual(d4.total_egresos, 300, '04-dic egresos');
    igual(d5.total_ingresos, 350, '05-dic ingresos'); igual(d2.total_ingresos, 0, '02-dic ingresos'); igual(d2.total_egresos, 0, '02-dic egresos');
    igual(d3.saldo_inicial_corte, 350, '03-dic saldo inicial');
    return `03-dic ingresos ${money(d3.total_ingresos)}; 04-dic egresos ${money(d4.total_egresos)}; 05-dic ingresos ${money(d5.total_ingresos)}; 02-dic sin movimientos`;
  }, { soloSemilla: true });

// =====================================================================
// SEGURIDAD (RBAC / IDOR / autenticación)
// =====================================================================
T('S-01', 'Seguridad', 'Acceso sin token a rutas protegidas', '401 en portal del miembro y en panel admin', async () => {
  const a = await http('GET', '/api/miembro/estado-cuenta'); const b = await http('GET', '/api/admin/resumen');
  assert(a.status === 401 && b.status === 401, `HTTP ${a.status} / ${b.status}`);
  return `estado-cuenta → ${a.status}; admin/resumen → ${b.status}`;
});

T('S-02', 'Seguridad', 'Token malformado y token firmado con otra clave que se hace pasar por ADMIN', '401 en ambos casos', async () => {
  const falso = jwt.sign({ id_usuario: 1, rol: 'ADMIN' }, 'otra_clave');
  const a = await http('GET', '/api/admin/resumen', { token: 'abc.def.ghi' }); const b = await http('GET', '/api/admin/resumen', { token: falso });
  assert(a.status === 401 && b.status === 401, `HTTP ${a.status} / ${b.status}`);
  return `token malformado → ${a.status}; token falsificado → ${b.status}`;
});

T('S-03', 'Seguridad', 'Un MIEMBRO consulta los endpoints de administración (GET)', '403 en todos', async () => {
  const rutas = ['/api/admin/resumen', '/api/admin/miembros', '/api/admin/cargos', '/api/admin/egresos', '/api/admin/corte-caja?fecha_inicio=2026-12-01&fecha_fin=2026-12-31'];
  const out = [];
  for (const r of rutas) { const x = await http('GET', r, { token: ana }); out.push(x.status); assert(x.status === 403, `${r} → ${x.status}`); }
  return `Códigos: ${out.join(', ')}`;
});

T('S-04', 'Seguridad', 'Un MIEMBRO intenta crear/editar registros financieros (POST/PATCH)', '403 y la BD no cambia (cargos, pagos, egresos, usuarios)', async () => {
  const antes = (await q('SELECT (SELECT count(*) FROM cargos) c,(SELECT count(*) FROM pagos) p,(SELECT count(*) FROM egresos) e,(SELECT count(*) FROM usuarios) u'))[0];
  const intentos = [
    ['POST', '/api/admin/cargos', { id_usuario: 2, tipo_cargo: 'EXTRAORDINARIO', concepto: 'hack', monto_total: 1 }],
    ['POST', '/api/admin/pagos', { id_cargo: 4, monto_abonado: 1, metodo_pago: 'EFECTIVO' }],
    ['POST', '/api/admin/egresos', { concepto: 'hack', categoria: 'x', monto: 1 }],
    ['POST', '/api/admin/miembros', { nombre_completo: 'x', correo: 'x@x.com', password: '123456' }],
    ['PATCH', '/api/admin/miembros/3', { cuota_mensual_base: 0 }],
  ];
  const cods = [];
  for (const [m, u, b] of intentos) { const r = await http(m, u, { token: ana, body: b }); cods.push(r.status); assert(r.status === 403, `${m} ${u} → ${r.status}`); }
  const despues = (await q('SELECT (SELECT count(*) FROM cargos) c,(SELECT count(*) FROM pagos) p,(SELECT count(*) FROM egresos) e,(SELECT count(*) FROM usuarios) u'))[0];
  assert(JSON.stringify(antes) === JSON.stringify(despues), 'La BD cambió');
  return `Códigos: ${cods.join(', ')}; conteos sin cambio (${JSON.stringify(despues)})`;
});

T('S-05', 'Seguridad', 'IDOR: Ana pide el estado de cuenta e intenta suplantar a Carlos (id 3) por query y por ruta',
  'Solo ve sus propios datos (id_usuario = 2); nada de Carlos', async () => {
    const vars = ['/api/miembro/estado-cuenta', '/api/miembro/estado-cuenta?id_usuario=3', '/api/miembro/estado-cuenta?id=3&usuario=3'];
    for (const v of vars) {
      const r = await http('GET', v, { token: ana });
      assert(r.status === 200, `${v} → ${r.status}`);
      assert(r.data.cargos.every((c) => c.id_usuario === 2), `${v}: aparecieron cargos ajenos`);
      assert(!JSON.stringify(r.data).includes('Cooperación Evento'), `${v}: apareció información de Carlos`);
      assert(!JSON.stringify(r.data).includes('TPV-99210'), `${v}: apareció un recibo de Carlos`);
    }
    const ruta = await http('GET', '/api/miembro/estado-cuenta/3', { token: ana });
    assert(ruta.status === 404, `ruta con id → ${ruta.status}`);
    const base = (await http('GET', '/api/miembro/estado-cuenta', { token: ana })).data;
    igual(base.saldo_pendiente_total, 300, 'saldo de Ana');
    return `3 variantes → solo cargos de Ana (${base.cargos.length}), saldo 300.00; /estado-cuenta/3 → 404`;
  }, { soloSemilla: true });

T('S-06', 'Seguridad', 'IDOR inverso: Carlos solo ve lo suyo', 'Cargos y recibos solo con id_usuario = 3', async () => {
  const r = (await http('GET', '/api/miembro/estado-cuenta', { token: carlos })).data;
  assert(r.cargos.every((c) => c.id_usuario === 3), 'cargos ajenos');
  assert(!JSON.stringify(r.pagos).includes('REC-001') && !JSON.stringify(r.pagos).includes('TRF-88412'), 'recibos de Ana visibles');
  return `${r.cargos.length} cargos propios; ningún folio de Ana visible`;
});

T('S-07', 'Seguridad', 'Ana intenta abonar al cargo #4 (de Carlos)', '403 y el saldo del cargo no cambia', async () => {
  const antes = (await q('SELECT saldo_pendiente FROM cargos WHERE id_cargo = 4'))[0].saldo_pendiente;
  const r = await http('POST', '/api/admin/pagos', { token: ana, body: { id_cargo: 4, monto_abonado: 10, metodo_pago: 'EFECTIVO' } });
  const despues = (await q('SELECT saldo_pendiente FROM cargos WHERE id_cargo = 4'))[0].saldo_pendiente;
  assert(r.status === 403 && antes === despues, `HTTP ${r.status}, saldo ${antes} → ${despues}`);
  return `HTTP ${r.status}; saldo cargo #4: ${antes} → ${despues}`;
});

T('S-08', 'Seguridad', 'Contraseñas almacenadas con hash BCrypt', 'Todas empiezan con $2 y ninguna es texto plano', async () => {
  const f = await q('SELECT correo, password_hash FROM usuarios');
  assert(f.every((u) => /^\$2[aby]\$\d{2}\$/.test(u.password_hash) && u.password_hash !== '123456'), 'hash inválido');
  return `${f.length} usuarios con hash bcrypt (${f[0].password_hash.slice(0, 7)}…)`;
});

T('S-09', 'Seguridad', 'Login con credenciales inválidas e intento de inyección SQL', '401 con el mismo mensaje genérico', async () => {
  const a = await http('POST', '/api/login', { body: { correo: 'admin@asociacion.org', password: 'mal' } });
  const b = await http('POST', '/api/login', { body: { correo: "' OR 1=1 --", password: 'x' } });
  const c = await http('POST', '/api/login', { body: { correo: 'noexiste@x.com', password: 'x' } });
  assert([a, b, c].every((x) => x.status === 401 && x.data.error === 'Credenciales inválidas'), `${a.status}/${b.status}/${c.status}`);
  return `HTTP ${a.status}/${b.status}/${c.status} — "Credenciales inválidas"`;
});

T('S-10', 'Seguridad', 'Baja lógica: un socio dado de baja pierde acceso aunque conserve su token', '401 con el token anterior y 401 al reintentar login', async () => {
  const correo = `baja${sello}@asociacion.org`;
  const alta = await http('POST', '/api/admin/miembros', { token: admin, body: { numero_socio: `B-${String(sello).slice(-6)}`, nombre_completo: 'Prueba Baja', correo, password: '123456', cuota_mensual_base: 100 } });
  assert(alta.status === 201, `alta → ${alta.status}`);
  const tk = await login(correo); assert(tk, 'no inició sesión');
  assert((await http('GET', '/api/miembro/estado-cuenta', { token: tk })).status === 200, 'acceso previo');
  const baja = await http('PATCH', `/api/admin/miembros/${alta.data.id_usuario}`, { token: admin, body: { activo: false } });
  assert(baja.status === 200, `baja → ${baja.status}`);
  const a = await http('GET', '/api/miembro/estado-cuenta', { token: tk }); const b = await http('POST', '/api/login', { body: { correo, password: '123456' } });
  assert(a.status === 401 && b.status === 401, `${a.status}/${b.status}`);
  return `token anterior → ${a.status}; nuevo login → ${b.status}`;
});

// =====================================================================
// PARCIALIDADES
// =====================================================================
async function nuevoCargo(idUsuario, monto, nombre) {
  const concepto = `${nombre} ${sello}`;
  const r = await http('POST', '/api/admin/cargos', { token: admin, body: { id_usuario: idUsuario, tipo_cargo: 'EXTRAORDINARIO', concepto, monto_total: monto } });
  assert(r.status === 201, `crear cargo → ${r.status} ${JSON.stringify(r.data)}`);
  return (await q('SELECT * FROM cargos WHERE concepto = $1', [concepto]))[0];
}
const abonar = (id, monto, metodo = 'EFECTIVO', referencia) => http('POST', '/api/admin/pagos', { token: admin, body: { id_cargo: id, monto_abonado: monto, metodo_pago: metodo, referencia } });
const cargoDB = async (id) => (await q('SELECT * FROM cargos WHERE id_cargo = $1', [id]))[0];

T('P-01', 'Parcialidades', 'Liquidar un cargo de $1,000.00 en 3 parcialidades (300 + 400 + 300) con métodos distintos',
  'PARCIAL (700) → PARCIAL (300) → LIQUIDADO (0)', async () => {
    const c = await nuevoCargo(2, 1000, 'Prueba parcialidades'); estado.cargoP = c.id_cargo;
    igual(c.saldo_pendiente, 1000, 'saldo inicial'); assert(c.estatus === 'PENDIENTE', 'debía iniciar PENDIENTE');
    const a = await abonar(c.id_cargo, 300, 'EFECTIVO', 'REC-T1'); assert(a.status === 201 && a.data.estatus === 'PARCIAL', `1º ${a.status}`); igual(a.data.saldo_pendiente, 700, '1º saldo');
    const b = await abonar(c.id_cargo, 400, 'TRANSFERENCIA', 'TRF-T2'); assert(b.data.estatus === 'PARCIAL', '2º'); igual(b.data.saldo_pendiente, 300, '2º saldo');
    const d = await abonar(c.id_cargo, 300, 'TARJETA', 'TPV-T3'); assert(d.data.estatus === 'LIQUIDADO', '3º'); igual(d.data.saldo_pendiente, 0, '3º saldo');
    return `PENDIENTE → PARCIAL(${money(a.data.saldo_pendiente)}) → PARCIAL(${money(b.data.saldo_pendiente)}) → LIQUIDADO(${money(d.data.saldo_pendiente)})`;
  });

T('P-02', 'Parcialidades', 'Intentar sobrepagar ($0.01 más que el saldo) y abonar a un cargo ya liquidado', '400 y el saldo no cambia', async () => {
  const c = await nuevoCargo(2, 100, 'Prueba sobrepago'); await abonar(c.id_cargo, 60);
  const sobre = await abonar(c.id_cargo, 40.01); assert(sobre.status === 400, `sobrepago → ${sobre.status}`);
  igual((await cargoDB(c.id_cargo)).saldo_pendiente, 40, 'saldo tras rechazo');
  const liq = await abonar(estado.cargoP, 1); assert(liq.status === 400, `abono a liquidado → ${liq.status}`);
  return `sobrepago → ${sobre.status} ("${sobre.data.error}"); abono a LIQUIDADO → ${liq.status}`;
});

T('P-03', 'Parcialidades', 'Montos inválidos: 0, negativo, texto, vacío, 3 decimales', '400 en todos y no se crea ningún pago', async () => {
  const c = await nuevoCargo(2, 50, 'Prueba montos invalidos'); const n0 = (await q('SELECT count(*)::int n FROM pagos'))[0].n;
  const cods = [];
  for (const m of [0, -5, 'abc', '', 10.999, null]) { const r = await abonar(c.id_cargo, m); cods.push(r.status); assert(r.status === 400, `monto ${JSON.stringify(m)} → ${r.status}`); }
  assert((await q('SELECT count(*)::int n FROM pagos'))[0].n === n0, 'se creó un pago');
  return `Códigos: ${cods.join(', ')}; pagos sin cambio (${n0})`;
});

T('P-04', 'Parcialidades', 'Precisión decimal: cargo de $0.30 pagado con $0.10 + $0.20 (en JavaScript 0.1+0.2 ≠ 0.3)', 'LIQUIDADO con saldo exacto 0.00', async () => {
  const c = await nuevoCargo(3, 0.3, 'Prueba decimales'); await abonar(c.id_cargo, 0.1); const r = await abonar(c.id_cargo, 0.2);
  assert(r.status === 201 && r.data.estatus === 'LIQUIDADO', `estatus ${r.data?.estatus}`); igual(r.data.saldo_pendiente, 0, 'saldo');
  return `estatus ${r.data.estatus}, saldo ${r.data.saldo_pendiente}`;
});

T('P-05', 'Parcialidades', 'Trazabilidad del cargo P-01: un registro por parcialidad con fecha/hora, monto, método, referencia y admin',
  '3 detalles (300, 400, 300); Σ detalle = monto_pagado = 1000', async () => {
    const f = await q(`SELECT p.id_pago, p.fecha_pago, p.metodo_pago, p.referencia, p.registrado_por, dp.monto_abonado
                       FROM detalle_pagos dp JOIN pagos p USING (id_pago) WHERE dp.id_cargo = $1 ORDER BY p.id_pago`, [estado.cargoP]);
    assert(f.length === 3, `${f.length} detalles`);
    assert(f.every((x) => x.fecha_pago && x.metodo_pago && x.referencia && x.registrado_por === 1), 'faltan campos de trazabilidad');
    assert(f.map((x) => x.metodo_pago).join() === 'EFECTIVO,TRANSFERENCIA,TARJETA', 'métodos');
    igual(f.reduce((a, x) => a + Number(x.monto_abonado), 0), 1000, 'Σ detalle'); igual((await cargoDB(estado.cargoP)).monto_pagado, 1000, 'monto_pagado');
    return f.map((x) => `#${x.id_pago} ${x.metodo_pago} ${money(x.monto_abonado)} ${x.referencia}`).join(' | ');
  });

T('P-06', 'Parcialidades', 'Recibo único repartido entre 2 cargos del mismo socio (300 = 200 + 100)', 'Cargo A LIQUIDADO; cargo B PARCIAL (200); 1 pago con 2 detalles', async () => {
  const A = await nuevoCargo(3, 200, 'Prueba recibo A'); const B = await nuevoCargo(3, 300, 'Prueba recibo B'); estado.recA = A.id_cargo; estado.recB = B.id_cargo;
  const r = await http('POST', '/api/admin/pagos', { token: admin, body: { metodo_pago: 'TRANSFERENCIA', referencia: 'MULTI-1', aplicaciones: [{ id_cargo: A.id_cargo, monto_abonado: 200 }, { id_cargo: B.id_cargo, monto_abonado: 100 }] } });
  assert(r.status === 201, `HTTP ${r.status} ${JSON.stringify(r.data)}`);
  const p = (await q('SELECT monto_total_recibido FROM pagos WHERE id_pago = $1', [r.data.id_pago]))[0]; igual(p.monto_total_recibido, 300, 'total recibo');
  assert((await q('SELECT 1 FROM detalle_pagos WHERE id_pago = $1', [r.data.id_pago])).length === 2, 'detalles');
  assert((await cargoDB(A.id_cargo)).estatus === 'LIQUIDADO' && (await cargoDB(B.id_cargo)).estatus === 'PARCIAL', 'estatus');
  igual((await cargoDB(B.id_cargo)).saldo_pendiente, 200, 'saldo B');
  return `recibo #${r.data.id_pago} = 300.00 → A LIQUIDADO, B PARCIAL (resta 200.00)`;
});

T('P-07', 'Parcialidades', 'Atomicidad (ACID): recibo con una aplicación válida y otra inválida', '400, rollback total: ningún pago nuevo y el cargo válido sin cambios', async () => {
  const n0 = (await q('SELECT count(*)::int n FROM pagos'))[0].n; const s0 = (await cargoDB(estado.recB)).saldo_pendiente;
  const r = await http('POST', '/api/admin/pagos', { token: admin, body: { metodo_pago: 'EFECTIVO', aplicaciones: [{ id_cargo: estado.recB, monto_abonado: 50 }, { id_cargo: estado.recA, monto_abonado: 10 }] } });
  assert(r.status === 400, `HTTP ${r.status}`);
  assert((await q('SELECT count(*)::int n FROM pagos'))[0].n === n0, 'quedó un pago huérfano'); igual((await cargoDB(estado.recB)).saldo_pendiente, s0, 'saldo B');
  return `HTTP ${r.status}; pagos ${n0} → ${n0}; saldo B ${money(s0)} → ${money(s0)}`;
});

T('P-08', 'Parcialidades', 'Recibo con cargos de socios distintos', '400', async () => {
  const x = await nuevoCargo(2, 10, 'Prueba mixto Ana'); const r = await http('POST', '/api/admin/pagos', { token: admin, body: { metodo_pago: 'EFECTIVO', aplicaciones: [{ id_cargo: x.id_cargo, monto_abonado: 5 }, { id_cargo: estado.recB, monto_abonado: 5 }] } });
  assert(r.status === 400, `HTTP ${r.status}`); return `HTTP ${r.status}: ${r.data.error}`;
});

T('P-09', 'Parcialidades', 'Concurrencia: dos abonos simultáneos por el saldo completo del mismo cargo', 'Solo uno se acepta (201) y el otro se rechaza (400); saldo final 0', async () => {
  const c = await nuevoCargo(2, 100, 'Prueba concurrencia');
  const [a, b] = await Promise.all([abonar(c.id_cargo, 100), abonar(c.id_cargo, 100)]);
  const cods = [a.status, b.status].sort(); assert(cods.join() === '201,400', `Códigos ${cods}`);
  const f = await cargoDB(c.id_cargo); igual(f.saldo_pendiente, 0, 'saldo'); igual(f.monto_pagado, 100, 'pagado');
  return `Códigos ${cods.join(' y ')}; monto_pagado ${f.monto_pagado}, saldo ${f.saldo_pendiente}`;
});

T('P-10', 'Parcialidades', 'Registro inmutable: intentar modificar o borrar pagos y detalle directamente en la BD', 'PostgreSQL rechaza UPDATE y DELETE (trigger)', async () => {
  const intentos = ['UPDATE pagos SET monto_total_recibido = 1 WHERE id_pago = 1', 'DELETE FROM pagos WHERE id_pago = 1', 'UPDATE detalle_pagos SET monto_abonado = 1 WHERE id_detalle = 1', 'DELETE FROM detalle_pagos WHERE id_detalle = 1'];
  const msgs = [];
  for (const sql of intentos) { try { await pool.query(sql); assert(false, `se permitió: ${sql}`); } catch (e) { assert(/inmutable/.test(e.message), `error inesperado: ${e.message}`); msgs.push('rechazado'); } }
  return `${msgs.length}/4 operaciones rechazadas ("…es inmutable: no se permite UPDATE/DELETE")`;
});

T('P-11', 'Parcialidades', 'Integridad en BD: modificar el saldo de un cargo a mano sin registrar el abono', 'COMMIT rechazado por descuadre; estatus incoherente rechazado por CHECK', async () => {
  const cl = await pool.connect(); let m1 = ''; let m2 = '';
  try {
    await cl.query('BEGIN'); await cl.query("UPDATE cargos SET monto_pagado = 10, saldo_pendiente = monto_total - 10, estatus = 'PARCIAL' WHERE id_cargo = 3");
    try { await cl.query('COMMIT'); assert(false, 'COMMIT permitido con descuadre'); } catch (e) { m1 = e.message; assert(/descuadrado/.test(m1), m1); }
  } finally { await cl.query('ROLLBACK').catch(() => {}); cl.release(); }
  try { await pool.query("UPDATE cargos SET estatus = 'LIQUIDADO' WHERE id_cargo = 3"); assert(false, 'estatus incoherente permitido'); } catch (e) { m2 = e.message; assert(/chk_estatus_consistente/.test(m2), m2); }
  return `1) ${m1} · 2) ${m2}`;
});

T('P-12', 'Parcialidades', 'Cuota mensual duplicada (mismo socio, mismo mes/año)', 'Se crea una vez; el segundo intento se rechaza', async () => {
  const body = { id_usuario: 2, tipo_cargo: 'CUOTA_MENSUAL', concepto: 'Cuota Ordinaria Junio 2027', periodo_mes: 6, periodo_anio: 2027 };
  const a = await http('POST', '/api/admin/cargos', { token: admin, body }); const b = await http('POST', '/api/admin/cargos', { token: admin, body });
  assert(a.status === 201 && b.status === 400, `${a.status}/${b.status}`);
  assert((await q("SELECT count(*)::int n FROM cargos WHERE id_usuario=2 AND periodo_mes=6 AND periodo_anio=2027"))[0].n === 1, 'duplicada');
  igual((await q("SELECT monto_total FROM cargos WHERE id_usuario=2 AND periodo_mes=6 AND periodo_anio=2027"))[0].monto_total, 500, 'usa cuota base');
  estado.cuotaJunio = (await q("SELECT id_cargo FROM cargos WHERE id_usuario=2 AND periodo_mes=6 AND periodo_anio=2027"))[0].id_cargo;
  return `1er intento ${a.status}, 2º intento ${b.status}; monto tomado de la cuota base (500.00)`;
});

T('P-13', 'Parcialidades', 'Cargo masivo "a todo el padrón activo" sin monto (usa la cuota base de cada socio)', 'Un cargo por socio activo con su cuota base; los dados de baja se omiten', async () => {
  const r = await http('POST', '/api/admin/cargos', { token: admin, body: { aplicar_todos: true, tipo_cargo: 'CUOTA_MENSUAL', concepto: 'Cuota Ordinaria Julio 2027', periodo_mes: 7, periodo_anio: 2027 } });
  assert(r.status === 201, `HTTP ${r.status}`);
  const activos = await q("SELECT id_usuario, cuota_mensual_base FROM usuarios WHERE rol='MIEMBRO' AND activo AND cuota_mensual_base > 0");
  const cargos = await q("SELECT id_usuario, monto_total FROM cargos WHERE periodo_mes=7 AND periodo_anio=2027");
  assert(cargos.length === activos.length, `${cargos.length} cargos vs ${activos.length} socios`);
  assert(activos.every((a) => c100(cargos.find((c) => c.id_usuario === a.id_usuario)?.monto_total) === c100(a.cuota_mensual_base)), 'montos distintos a la cuota base');
  return `${cargos.length} cargos creados para ${activos.length} socios activos (omitidos: ${r.data.omitidos})`;
});

T('P-14', 'Parcialidades', 'Validaciones al emitir cargos', '400: extraordinario sin monto; cuota sin mes; tipo inválido; monto negativo', async () => {
  const base = { token: admin }; const cods = [];
  for (const body of [
    { id_usuario: 2, tipo_cargo: 'EXTRAORDINARIO', concepto: 'x' }, { id_usuario: 2, tipo_cargo: 'CUOTA_MENSUAL', concepto: 'x', monto_total: 10 },
    { id_usuario: 2, tipo_cargo: 'OTRO', concepto: 'x', monto_total: 10 }, { id_usuario: 2, tipo_cargo: 'EXTRAORDINARIO', concepto: 'x', monto_total: -10 }]) {
    const r = await http('POST', '/api/admin/cargos', { ...base, body }); cods.push(r.status); assert(r.status === 400, `${JSON.stringify(body)} → ${r.status}`);
  }
  return `Códigos: ${cods.join(', ')}`;
});

// =====================================================================
// EGRESOS Y FONDO ACUMULADO
// =====================================================================
T('E-01', 'Egresos y fondo', 'Registrar un egreso de $123.45', 'Total gastado +123.45; saldo neto −123.45; recaudado sin cambio', async () => {
  const a = (await http('GET', '/api/admin/resumen', { token: admin })).data;
  const e = await http('POST', '/api/admin/egresos', { token: admin, body: { concepto: `Prueba egreso ${sello}`, categoria: 'Servicios', monto: 123.45, comprobante_ref: 'FAC-T1' } });
  assert(e.status === 201, `HTTP ${e.status}`);
  const b = (await http('GET', '/api/admin/resumen', { token: admin })).data;
  igual(b.total_gastado - a.total_gastado, 123.45, 'Δ gastado'); igual(b.saldo_neto - a.saldo_neto, -123.45, 'Δ neto'); igual(b.total_recaudado, a.total_recaudado, 'recaudado');
  return `Gastado ${money(a.total_gastado)} → ${money(b.total_gastado)}; Neto ${money(a.saldo_neto)} → ${money(b.saldo_neto)}`;
});

T('E-02', 'Egresos y fondo', 'Registrar un abono de $50.00', 'Total recaudado +50.00; saldo neto +50.00; gastado sin cambio', async () => {
  const a = (await http('GET', '/api/admin/resumen', { token: admin })).data;
  const p = await abonar(estado.cuotaJunio, 50, 'EFECTIVO', 'REC-T50'); assert(p.status === 201, `HTTP ${p.status}`);
  const b = (await http('GET', '/api/admin/resumen', { token: admin })).data;
  igual(b.total_recaudado - a.total_recaudado, 50, 'Δ recaudado'); igual(b.saldo_neto - a.saldo_neto, 50, 'Δ neto'); igual(b.total_gastado, a.total_gastado, 'gastado');
  return `Recaudado ${money(a.total_recaudado)} → ${money(b.total_recaudado)}; Neto ${money(a.saldo_neto)} → ${money(b.saldo_neto)}`;
});

T('E-03', 'Egresos y fondo', 'Egresos inválidos (monto 0, negativo, texto; concepto o categoría vacíos)', '400 y no se crea ningún egreso', async () => {
  const n0 = (await q('SELECT count(*)::int n FROM egresos'))[0].n; const cods = [];
  for (const b of [{ concepto: 'x', categoria: 'y', monto: 0 }, { concepto: 'x', categoria: 'y', monto: -3 }, { concepto: 'x', categoria: 'y', monto: 'abc' }, { concepto: '', categoria: 'y', monto: 5 }, { concepto: 'x', categoria: '', monto: 5 }]) {
    const r = await http('POST', '/api/admin/egresos', { token: admin, body: b }); cods.push(r.status); assert(r.status === 400, `${JSON.stringify(b)} → ${r.status}`);
  }
  assert((await q('SELECT count(*)::int n FROM egresos'))[0].n === n0, 'se creó un egreso');
  return `Códigos: ${cods.join(', ')}; egresos sin cambio (${n0})`;
});

T('E-04', 'Egresos y fondo', 'Cuadre global del tablero contra la BD', 'recaudado = Σ pagos; gastado = Σ egresos; neto = recaudado − gastado; Σ pagos = Σ detalle = Σ monto_pagado', async () => {
  const r = (await http('GET', '/api/admin/resumen', { token: admin })).data;
  const raw = (await q('SELECT (SELECT sum(monto_total_recibido) FROM pagos) p,(SELECT sum(monto) FROM egresos) e,(SELECT sum(monto_abonado) FROM detalle_pagos) d,(SELECT sum(monto_pagado) FROM cargos) c,(SELECT sum(saldo_pendiente) FROM cargos) s,(SELECT sum(monto_total) FROM cargos) t'))[0];
  igual(r.total_recaudado, raw.p, 'recaudado'); igual(r.total_gastado, raw.e, 'gastado'); igual(r.saldo_neto, raw.p - raw.e, 'neto');
  igual(raw.p, raw.d, 'Σ pagos vs Σ detalle'); igual(raw.d, raw.c, 'Σ detalle vs Σ monto_pagado'); igual(raw.t, Number(raw.c) + Number(raw.s), 'Σ total = pagado + pendiente');
  return `Σ pagos ${money(raw.p)} = Σ detalle ${money(raw.d)} = Σ monto_pagado ${money(raw.c)}; Neto ${money(r.saldo_neto)}`;
});

// =====================================================================
// CORTE DE CAJA — verificación cruzada (siempre)
// =====================================================================
T('C-04', 'Corte de caja', 'Verificación cruzada: el corte del API contra SQL independiente sobre las tablas (3 rangos)',
  'Las 5 cifras del corte coinciden al centavo; Σ desglose = totales; saldo final = saldo inicial + ingresos − egresos', async () => {
    const rangos = [['2026-12-01', '2026-12-31'], ['2025-01-01', '2030-12-31'], ['2026-11-15', '2026-12-04']]; const out = [];
    for (const [fi, ff] of rangos) {
      const r = (await http('GET', `/api/admin/corte-caja?fecha_inicio=${fi}&fecha_fin=${ff}`, { token: admin })).data;
      const raw = (await q(`SELECT
          COALESCE((SELECT SUM(monto_total_recibido) FROM pagos WHERE (fecha_pago AT TIME ZONE $3)::date < $1::date),0) - COALESCE((SELECT SUM(monto) FROM egresos WHERE (fecha_egreso AT TIME ZONE $3)::date < $1::date),0) AS ini,
          COALESCE((SELECT SUM(monto_total_recibido) FROM pagos WHERE (fecha_pago AT TIME ZONE $3)::date BETWEEN $1::date AND $2::date),0) AS ing,
          COALESCE((SELECT SUM(monto) FROM egresos WHERE (fecha_egreso AT TIME ZONE $3)::date BETWEEN $1::date AND $2::date),0) AS egr`, [fi, ff, TZ]))[0];
      const s = r.resumen;
      igual(s.saldo_inicial_corte, raw.ini, `${fi}: inicial`); igual(s.total_ingresos, raw.ing, `${fi}: ingresos`); igual(s.total_egresos, raw.egr, `${fi}: egresos`);
      igual(s.balance_neto_periodo, raw.ing - raw.egr, `${fi}: neto`); igual(s.saldo_final_caja, Number(raw.ini) + Number(raw.ing) - Number(raw.egr), `${fi}: final`);
      igual(r.ingresos.reduce((a, x) => a + Number(x.monto_abonado), 0), s.total_ingresos, `${fi}: Σ desglose ingresos`);
      igual(r.egresos.reduce((a, x) => a + Number(x.monto), 0), s.total_egresos, `${fi}: Σ desglose egresos`);
      out.push(`${fi}→${ff}: ${money(s.saldo_inicial_corte)}+${money(s.total_ingresos)}−${money(s.total_egresos)}=${money(s.saldo_final_caja)}`);
    }
    return out.join(' | ');
  });

T('C-05', 'Corte de caja', 'Corte hasta una fecha futura = fondo disponible actual del tablero', 'saldo_final_caja = saldo_neto del resumen', async () => {
  const r = (await http('GET', '/api/admin/corte-caja?fecha_inicio=2020-01-01&fecha_fin=2099-12-31', { token: admin })).data.resumen;
  const t = (await http('GET', '/api/admin/resumen', { token: admin })).data; igual(r.saldo_final_caja, t.saldo_neto, 'final vs neto');
  return `Saldo final ${money(r.saldo_final_caja)} = Saldo neto del tablero ${money(t.saldo_neto)}`;
});

T('C-06', 'Corte de caja', 'Rango sin movimientos (año 2020)', 'Todo en 0.00 y desgloses vacíos', async () => {
  const r = (await http('GET', '/api/admin/corte-caja?fecha_inicio=2020-01-01&fecha_fin=2020-12-31', { token: admin })).data;
  ['saldo_inicial_corte', 'total_ingresos', 'total_egresos', 'balance_neto_periodo', 'saldo_final_caja'].forEach((k) => igual(r.resumen[k], 0, k));
  assert(r.ingresos.length === 0 && r.egresos.length === 0, 'desglose no vacío'); return 'Resumen en 0.00 y sin renglones';
});

T('C-07', 'Corte de caja', 'Parámetros inválidos: faltantes, fecha inexistente, texto, inicio posterior al fin', '400 en todos', async () => {
  const cods = [];
  for (const u of ['', '?fecha_inicio=2026-12-01', '?fecha_inicio=2026-13-45&fecha_fin=2026-12-31', '?fecha_inicio=abc&fecha_fin=def', '?fecha_inicio=2026-12-31&fecha_fin=2026-12-01']) {
    const r = await http('GET', '/api/admin/corte-caja' + u, { token: admin }); cods.push(r.status); assert(r.status === 400, `${u} → ${r.status}`);
  }
  return `Códigos: ${cods.join(', ')}`;
});

// =====================================================================
// EJECUCIÓN Y REPORTE
// =====================================================================
(async () => {
  try {
    admin = await login('admin@asociacion.org'); ana = await login('ana.lopez@asociacion.org'); carlos = await login('carlos.mendoza@asociacion.org');
    assert(admin && ana && carlos, 'No se pudo iniciar sesión con los usuarios semilla (¿ejecutaste database.sql y está corriendo el servidor?)');
  } catch (e) { console.error('✖ Preparación fallida:', e.message); process.exit(2); }

  const c = (await q('SELECT (SELECT count(*) FROM pagos)::int p,(SELECT count(*) FROM cargos)::int c,(SELECT count(*) FROM egresos)::int e,(SELECT count(*) FROM usuarios)::int u'))[0];
  fresca = c.p === 3 && c.c === 4 && c.e === 2 && c.u === 3;

  // Las pruebas "soloSemilla" van primero (datos intactos)
  const orden = [...tests.filter((t) => t.soloSemilla), ...tests.filter((t) => !t.soloSemilla)];
  const resultados = [];
  for (const t of orden) {
    if (t.soloSemilla && !fresca) { resultados.push({ ...t, estado: 'OMITIDA', obtenido: 'La BD ya tiene datos de pruebas anteriores; ejecuta database.sql para reiniciarla.' }); continue; }
    try { resultados.push({ ...t, estado: 'PASÓ', obtenido: await t.fn() }); }
    catch (e) { resultados.push({ ...t, estado: 'FALLÓ', obtenido: e.message }); }
  }

  const cats = ['Seguridad', 'Parcialidades', 'Egresos y fondo', 'Corte de caja'];
  const num = (id) => Number(id.split('-')[1]);
  const esc = (s) => String(s).replace(/\|/g, '\\|').replace(/\n/g, ' ');
  const icon = { 'PASÓ': '✅ PASÓ', 'FALLÓ': '❌ FALLÓ', 'OMITIDA': '⏭ OMITIDA' };
  let md = `# Matriz de Pruebas de Seguridad y Cuadre Financiero\n\n`;
  md += `**Proyecto:** Sistema Web de Control Financiero y Cuotas de Asociación  \n**Fecha de ejecución:** ${new Date().toLocaleString('es-MX', { timeZone: TZ })} (${TZ})  \n`;
  md += `**Entorno:** Node ${process.version} · PostgreSQL · API en ${BASE}  \n**Ejecución:** \`npm test\` (script \`tests/pruebas.js\`) sobre la BD sembrada con \`database.sql\`\n\n`;
  const tot = { 'PASÓ': 0, 'FALLÓ': 0, 'OMITIDA': 0 }; resultados.forEach((r) => tot[r.estado]++);
  md += `**Resumen:** ${resultados.length} pruebas — ✅ ${tot['PASÓ']} pasaron · ❌ ${tot['FALLÓ']} fallaron · ⏭ ${tot['OMITIDA']} omitidas\n\n`;
  md += `Cobertura de los 4 puntos exigidos: (a) bloqueo de acceso cruzado → S-01…S-10 · (b) liquidación en parcialidades → P-01…P-14 · (c) descuento de egresos sobre el fondo → E-01…E-04 · (d) cuadre exacto del corte de caja → C-01…C-07.\n\n`;
  for (const cat of cats) {
    md += `## ${cat}\n\n| ID | Prueba | Resultado esperado | Resultado obtenido | Estado |\n|---|---|---|---|---|\n`;
    for (const r of resultados.filter((x) => x.categoria === cat).sort((a, b) => num(a.id) - num(b.id))) md += `| ${r.id} | ${esc(r.prueba)} | ${esc(r.esperado)} | ${esc(r.obtenido)} | ${icon[r.estado]} |\n`;
    md += '\n';
  }
  fs.writeFileSync(path.join(__dirname, '..', 'MATRIZ_PRUEBAS.md'), md);

  for (const r of resultados) console.log(`${icon[r.estado].padEnd(11)} ${r.id}  ${r.prueba}${r.estado === 'FALLÓ' ? `\n             → ${r.obtenido}` : ''}`);
  console.log(`\n${resultados.length} pruebas: ${tot['PASÓ']} pasaron, ${tot['FALLÓ']} fallaron, ${tot['OMITIDA']} omitidas. Reporte: MATRIZ_PRUEBAS.md`);
  await pool.end();
  process.exit(tot['FALLÓ'] ? 1 : 0);
})();
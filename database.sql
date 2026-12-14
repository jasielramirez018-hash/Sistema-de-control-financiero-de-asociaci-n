--El script SQL de arriba (respaldo para entregar)

--permite volver a correr el script y la tipos enumerados
DROP TABLE IF EXISTS detalle_pagos, pagos, egresos, cargos, usuarios CASCADE;
DROP FUNCTION IF EXISTS fn_inmutable(), fn_verificar_cuadre_pago(), fn_verificar_cuadre_cargo();
DROP TYPE IF EXISTS metodo_pago, estatus_cargo, tipo_cargo, rol_usuario;
CREATE TYPE rol_usuario AS ENUM ('ADMIN', 'MIEMBRO');
CREATE TYPE tipo_cargo AS ENUM ('CUOTA_MENSUAL', 'EXTRAORDINARIO');
CREATE TYPE estatus_cargo AS ENUM ('PENDIENTE', 'PARCIAL', 'LIQUIDADO');
CREATE TYPE metodo_pago AS ENUM ('EFECTIVO', 'TRANSFERENCIA', 'TARJETA');


CREATE TABLE usuarios (
    id_usuario INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    numero_socio VARCHAR(20) UNIQUE,
    nombre_completo VARCHAR(120) NOT NULL,
    correo VARCHAR(100) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    rol rol_usuario NOT NULL DEFAULT 'MIEMBRO',
    cuota_mensual_base NUMERIC(10,2) NOT NULL DEFAULT 0.00 CHECK (cuota_mensual_base >= 0),
    activo BOOLEAN NOT NULL DEFAULT TRUE,
    fecha_registro TIMESTAMPTZ NOT NULL DEFAULT NOW()
);


CREATE TABLE cargos (
    id_cargo INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id_usuario INT NOT NULL REFERENCES usuarios(id_usuario) ON DELETE RESTRICT,
    tipo_cargo tipo_cargo NOT NULL,
    concepto VARCHAR(150) NOT NULL,
    periodo_mes SMALLINT CHECK (periodo_mes BETWEEN 1 AND 12),
    periodo_anio SMALLINT CHECK (periodo_anio >= 2000),
    monto_total NUMERIC(10,2) NOT NULL CHECK (monto_total > 0),
    monto_pagado NUMERIC(10,2) NOT NULL DEFAULT 0.00 CHECK (monto_pagado >= 0),
    saldo_pendiente NUMERIC(10,2) NOT NULL CHECK (saldo_pendiente >= 0),
    estatus estatus_cargo NOT NULL DEFAULT 'PENDIENTE',
    fecha_emision DATE NOT NULL DEFAULT CURRENT_DATE,
    fecha_vencimiento DATE,
    CONSTRAINT chk_saldo_consistente CHECK (saldo_pendiente = monto_total - monto_pagado),
    CONSTRAINT chk_no_sobrepago_cargo CHECK (monto_pagado <= monto_total),
    CONSTRAINT chk_periodo_cuota CHECK (
        (tipo_cargo = 'CUOTA_MENSUAL' AND periodo_mes IS NOT NULL AND periodo_anio IS NOT NULL)
        OR (tipo_cargo = 'EXTRAORDINARIO')
    ), --el estatus siempre debe coincidir con los montos
    CONSTRAINT chk_estatus_consistente CHECK (
        (estatus = 'PENDIENTE' AND monto_pagado = 0)
        OR (estatus = 'PARCIAL'   AND monto_pagado > 0 AND monto_pagado < monto_total)
        OR (estatus = 'LIQUIDADO' AND monto_pagado = monto_total)
    ),
    CONSTRAINT chk_vencimiento CHECK (fecha_vencimiento IS NULL OR fecha_vencimiento >= fecha_emision)
);

--una sola cuota mensual por socio y periodo y  evita cobrar dos veces el mismo mes
CREATE UNIQUE INDEX uq_cuota_por_periodo
    ON cargos (id_usuario, periodo_anio, periodo_mes)
    WHERE tipo_cargo = 'CUOTA_MENSUAL';
CREATE TABLE pagos (
    id_pago INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id_usuario INT NOT NULL REFERENCES usuarios(id_usuario) ON DELETE RESTRICT,
    registrado_por INT NOT NULL REFERENCES usuarios(id_usuario) ON DELETE RESTRICT,
    fecha_pago TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    monto_total_recibido NUMERIC(10,2) NOT NULL CHECK (monto_total_recibido > 0),
    metodo_pago metodo_pago NOT NULL,
    referencia VARCHAR(80)
);

-- antes ON DELETE CASCADE ahora restrict para no perder trazabilidad
CREATE TABLE detalle_pagos (
    id_detalle INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    id_pago INT NOT NULL REFERENCES pagos(id_pago) ON DELETE RESTRICT,
    id_cargo INT NOT NULL REFERENCES cargos(id_cargo) ON DELETE RESTRICT,
    monto_abonado NUMERIC(10,2) NOT NULL CHECK (monto_abonado > 0)
);


CREATE TABLE egresos (
    id_egreso INT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    registrado_por INT NOT NULL REFERENCES usuarios(id_usuario) ON DELETE RESTRICT,
    concepto VARCHAR(150) NOT NULL,
    categoria VARCHAR(60) NOT NULL,
    monto NUMERIC(10,2) NOT NULL CHECK (monto > 0),
    fecha_egreso TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    comprobante_ref VARCHAR(100)
);

--indices
CREATE INDEX idx_cargos_usuario ON cargos(id_usuario);
CREATE INDEX idx_cargos_estatus ON cargos(estatus);
CREATE INDEX idx_pagos_usuario_fecha ON pagos(id_usuario, fecha_pago);
CREATE INDEX idx_pagos_fecha ON pagos(fecha_pago);
CREATE INDEX idx_detalle_pagos_pago ON detalle_pagos(id_pago);
CREATE INDEX idx_detalle_pagos_cargo ON detalle_pagos(id_cargo);
CREATE INDEX idx_egresos_fecha ON egresos(fecha_egreso);

--  Registro histórico INMUTABLE de abonos y
--    Un pago o su detalle nunca se editan ni se borran 
CREATE FUNCTION fn_inmutable() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'La tabla % es inmutable: no se permite % (trazabilidad de abonos)', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_pagos_inmutable
    BEFORE UPDATE OR DELETE ON pagos
    FOR EACH ROW EXECUTE FUNCTION fn_inmutable();
CREATE TRIGGER trg_detalle_pagos_inmutable
    BEFORE UPDATE OR DELETE ON detalle_pagos
    FOR EACH ROW EXECUTE FUNCTION fn_inmutable();

-- 9. NUEVO: Cuadre automático (se valida al hacer COMMIT)
--    a) Un recibo debe repartirse exactamente en su detalle: SUM(detalle) = monto_total_recibido
--    b) Un cargo debe cuadrar con sus abonos:                 SUM(detalle) = monto_pagado
CREATE FUNCTION fn_verificar_cuadre_pago() RETURNS trigger AS $$
DECLARE v_detalle NUMERIC(12,2); v_recibido NUMERIC(12,2);
BEGIN
    SELECT COALESCE(SUM(monto_abonado), 0) INTO v_detalle FROM detalle_pagos WHERE id_pago = NEW.id_pago;
    SELECT monto_total_recibido INTO v_recibido FROM pagos WHERE id_pago = NEW.id_pago;
    IF v_detalle <> v_recibido THEN
        RAISE EXCEPTION 'Pago % descuadrado: recibido % vs aplicado a cargos %', NEW.id_pago, v_recibido, v_detalle;
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE FUNCTION fn_verificar_cuadre_cargo() RETURNS trigger AS $$
DECLARE v_detalle NUMERIC(12,2); v_pagado NUMERIC(12,2);
BEGIN
    SELECT COALESCE(SUM(monto_abonado), 0) INTO v_detalle FROM detalle_pagos WHERE id_cargo = NEW.id_cargo;
    SELECT monto_pagado INTO v_pagado FROM cargos WHERE id_cargo = NEW.id_cargo;
    IF v_detalle <> v_pagado THEN
        RAISE EXCEPTION 'Cargo % descuadrado: monto_pagado % vs suma de abonos %', NEW.id_cargo, v_pagado, v_detalle;
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE CONSTRAINT TRIGGER trg_cuadre_pago_en_pagos
    AFTER INSERT ON pagos DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION fn_verificar_cuadre_pago();
CREATE CONSTRAINT TRIGGER trg_cuadre_pago_en_detalle
    AFTER INSERT ON detalle_pagos DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION fn_verificar_cuadre_pago();
CREATE CONSTRAINT TRIGGER trg_cuadre_cargo_en_cargos
    AFTER INSERT OR UPDATE ON cargos DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION fn_verificar_cuadre_cargo();
CREATE CONSTRAINT TRIGGER trg_cuadre_cargo_en_detalle
    AFTER INSERT ON detalle_pagos DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION fn_verificar_cuadre_cargo();

-- el hash solo bcrypt, 10 rondas
INSERT INTO usuarios (numero_socio, nombre_completo, correo, password_hash, rol, cuota_mensual_base, activo)
VALUES
    (NULL, 'Admin General ISC', 'admin@asociacion.org', '$2b$10$fj2Tn4VgdiFZrEccjGIi6ezrSegeEA36OuM32NjTiqwwN9LLBJWU2', 'ADMIN', 0.00, TRUE),
    ('SOC-001', 'Ana Sofía López', 'ana.lopez@asociacion.org', '$2b$10$fj2Tn4VgdiFZrEccjGIi6ezrSegeEA36OuM32NjTiqwwN9LLBJWU2', 'MIEMBRO', 500.00, TRUE),
    ('SOC-002', 'Carlos Mendoza', 'carlos.mendoza@asociacion.org', '$2b$10$fj2Tn4VgdiFZrEccjGIi6ezrSegeEA36OuM32NjTiqwwN9LLBJWU2', 'MIEMBRO', 500.00, TRUE);

-- los cargos y los  pagos y detalle van en una transaccion para que el cuadre diferido se valide al final
BEGIN;

INSERT INTO cargos (id_usuario, tipo_cargo, concepto, periodo_mes, periodo_anio, monto_total, monto_pagado, saldo_pendiente, estatus, fecha_emision, fecha_vencimiento)
VALUES
    (2, 'CUOTA_MENSUAL', 'Cuota Ordinaria Noviembre 2026', 11, 2026, 500.00, 500.00, 0.00, 'LIQUIDADO', '2026-11-01', '2026-11-15'),
    (2, 'CUOTA_MENSUAL', 'Cuota Ordinaria Diciembre 2026', 12, 2026, 500.00, 200.00, 300.00, 'PARCIAL', '2026-12-01', '2026-12-15'),
    (3, 'CUOTA_MENSUAL', 'Cuota Ordinaria Diciembre 2026', 12, 2026, 500.00, 0.00, 500.00, 'PENDIENTE', '2026-12-01', '2026-12-15'),
    (3, 'EXTRAORDINARIO', 'Cooperación Evento Anual 2026', NULL, NULL, 800.00, 350.00, 450.00, 'PARCIAL', '2026-12-02', '2026-12-20');

INSERT INTO pagos (id_usuario, registrado_por, fecha_pago, monto_total_recibido, metodo_pago, referencia)
VALUES
    (2, 1, '2026-11-10 10:30:00-07', 500.00, 'TRANSFERENCIA', 'TRF-88412'),
    (2, 1, '2026-12-03 12:15:00-07', 200.00, 'EFECTIVO', 'REC-001'),
    (3, 1, '2026-12-05 16:40:00-07', 350.00, 'TARJETA', 'TPV-99210');

INSERT INTO detalle_pagos (id_pago, id_cargo, monto_abonado)
VALUES
    (1, 1, 500.00),
    (2, 2, 200.00),
    (3, 4, 350.00);

COMMIT;

INSERT INTO egresos (registrado_por, concepto, categoria, monto, fecha_egreso, comprobante_ref)
VALUES
    (1, 'Compra de papelería y carpetas', 'Papelería', 150.00, '2026-11-20 11:00:00-07', 'FAC-A102'),
    (1, 'Mantenimiento de sala de juntas', 'Mantenimiento', 300.00, '2026-12-04 14:20:00-07', 'NOTA-445');





	
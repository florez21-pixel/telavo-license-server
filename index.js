'use strict';

const express  = require('express');
const cors     = require('cors');
const crypto   = require('crypto');
const fs       = require('fs');
const path     = require('path');

const app     = express();
const PORT    = process.env.PORT    || 3000;
const SECRET  = process.env.TELAVO_SECRET || 'TeLaVo$D3t4il1ng#2024!S3cr3t';
const API_KEY = process.env.API_KEY       || 'telavo-api-2024-supersecreto';

// ── BASE DE DATOS EN MEMORIA (JSON simple) ────────────────────────────────────
// Railway no tiene disco persistente en el plan gratis — usamos un JSON en memoria
// que se recarga desde variable de entorno LICENSES_DATA
let licenses = {};

function loadLicenses() {
  try {
    const data = process.env.LICENSES_DATA;
    if (data) licenses = JSON.parse(data);
  } catch { licenses = {}; }
}

function saveLicenses() {
  // En Railway no podemos escribir a disco — los datos viven en memoria
  // Para persistencia real necesitarías Railway + PostgreSQL (también gratis)
  // Por ahora funciona mientras el servidor no se reinicie
  console.log('[DB] Licencias en memoria:', Object.keys(licenses).length);
}

loadLicenses();

// ── ALGORITMO ─────────────────────────────────────────────────────────────────
const CHARSET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';

function generateKey(machineId, expiresAt) {
  const payload = [machineId.toUpperCase().trim(), expiresAt || 'PERMANENT'].join('|');
  const hmac    = crypto.createHmac('sha256', SECRET).update(payload).digest('hex');
  let raw = '';
  for (let i = 0; i < 25; i++) {
    raw += CHARSET[parseInt(hmac.slice(i * 2, i * 2 + 2), 16) % CHARSET.length];
  }
  return raw.match(/.{5}/g).join('-');
}

// ── MIDDLEWARE ────────────────────────────────────────────────────────────────
app.use(cors());
app.use(express.json());

function requireApiKey(req, res, next) {
  const key = req.headers['x-api-key'] || req.query.api_key;
  if (key !== API_KEY) return res.status(401).json({ ok: false, error: 'No autorizado' });
  next();
}

// ── RUTA PÚBLICA — TelavoDetailing consulta esto al arrancar ─────────────────
app.get('/check/:machineId', (req, res) => {
  try {
    const mid = req.params.machineId?.toUpperCase().trim();
    if (!mid) return res.json({ ok: false, valid: false });

    const lic = licenses[mid];

    if (!lic) {
      return res.json({
        ok: true, valid: false, reason: 'not_found',
        message: 'No hay licencia registrada. Contacta al soporte.',
      });
    }

    if (lic.status === 'revoked') {
      return res.json({
        ok: true, valid: false, reason: 'revoked',
        message: 'Tu licencia fue revocada. Contacta al soporte.',
      });
    }

    if (lic.expires_at) {
      const today = new Date().toISOString().slice(0, 10);
      if (lic.expires_at < today) {
        return res.json({
          ok: true, valid: false, reason: 'expired',
          message: 'Tu membresía venció. Renueva para continuar.',
          expires_at: lic.expires_at,
        });
      }
    }

    return res.json({
      ok:          true,
      valid:       true,
      reason:      'active',
      client_name: lic.client_name,
      expires_at:  lic.expires_at || null,
      permanent:   !lic.expires_at,
      message:     lic.expires_at ? `Activa hasta ${lic.expires_at}` : 'Licencia permanente ♾️',
    });
  } catch (e) {
    // Si el servidor falla → no bloqueamos al cliente
    return res.json({ ok: false, valid: true, reason: 'server_error' });
  }
});

// ── ADMIN: listar licencias ───────────────────────────────────────────────────
app.get('/admin/licenses', requireApiKey, (req, res) => {
  try {
    const list = Object.values(licenses).sort((a, b) =>
      new Date(b.issued_at) - new Date(a.issued_at)
    );
    res.json({ ok: true, data: list });
  } catch (e) { res.json({ ok: false, error: e.message }); }
});

// ── ADMIN: crear o renovar licencia ──────────────────────────────────────────
app.post('/admin/licenses', requireApiKey, (req, res) => {
  try {
    const { machineId, clientName, diasDuracion, notes } = req.body;
    if (!machineId || !clientName)
      return res.json({ ok: false, error: 'machineId y clientName son requeridos' });

    const mid = machineId.toUpperCase().trim();
    let expiresAt = null;
    if (diasDuracion && parseInt(diasDuracion) > 0) {
      const d = new Date();
      d.setDate(d.getDate() + parseInt(diasDuracion));
      expiresAt = d.toISOString().slice(0, 10);
    }

    const key = generateKey(mid, expiresAt);
    licenses[mid] = {
      machine_id:  mid,
      client_name: clientName,
      license_key: key,
      status:      'active',
      expires_at:  expiresAt,
      notes:       notes || '',
      issued_at:   new Date().toISOString(),
    };
    saveLicenses();

    res.json({ ok: true, data: { machineId: mid, key, expiresAt, clientName } });
  } catch (e) { res.json({ ok: false, error: e.message }); }
});

// ── ADMIN: revocar ────────────────────────────────────────────────────────────
app.post('/admin/licenses/revoke', requireApiKey, (req, res) => {
  try {
    const { machineId } = req.body;
    if (!machineId) return res.json({ ok: false, error: 'machineId requerido' });
    const mid = machineId.toUpperCase().trim();
    if (!licenses[mid]) return res.json({ ok: false, error: 'Licencia no encontrada' });
    licenses[mid].status     = 'revoked';
    licenses[mid].revoked_at = new Date().toISOString();
    saveLicenses();
    res.json({ ok: true, message: `Licencia de ${mid} revocada inmediatamente` });
  } catch (e) { res.json({ ok: false, error: e.message }); }
});

// ── ADMIN: restaurar ──────────────────────────────────────────────────────────
app.post('/admin/licenses/restore', requireApiKey, (req, res) => {
  try {
    const { machineId, diasDuracion } = req.body;
    if (!machineId) return res.json({ ok: false, error: 'machineId requerido' });
    const mid = machineId.toUpperCase().trim();
    if (!licenses[mid]) return res.json({ ok: false, error: 'Licencia no encontrada' });
    let expiresAt = null;
    if (diasDuracion && parseInt(diasDuracion) > 0) {
      const d = new Date();
      d.setDate(d.getDate() + parseInt(diasDuracion));
      expiresAt = d.toISOString().slice(0, 10);
    }
    const key = generateKey(mid, expiresAt);
    licenses[mid].status     = 'active';
    licenses[mid].license_key= key;
    licenses[mid].expires_at = expiresAt;
    licenses[mid].revoked_at = null;
    saveLicenses();
    res.json({ ok: true, data: { key, expiresAt } });
  } catch (e) { res.json({ ok: false, error: e.message }); }
});

// ── ADMIN: stats ──────────────────────────────────────────────────────────────
app.get('/admin/stats', requireApiKey, (req, res) => {
  try {
    const today   = new Date().toISOString().slice(0, 10);
    const all     = Object.values(licenses);
    const pronto  = new Date(); pronto.setDate(pronto.getDate() + 7);
    const prontoDt= pronto.toISOString().slice(0, 10);
    res.json({
      ok: true,
      data: {
        total:     all.length,
        activas:   all.filter(l => l.status === 'active' && (!l.expires_at || l.expires_at >= today)).length,
        vencidas:  all.filter(l => l.status === 'active' && l.expires_at && l.expires_at < today).length,
        revocadas: all.filter(l => l.status === 'revoked').length,
        porVencer: all.filter(l => l.status === 'active' && l.expires_at && l.expires_at >= today && l.expires_at <= prontoDt).length,
      },
    });
  } catch (e) { res.json({ ok: false, error: e.message }); }
});

// ── HEALTH ────────────────────────────────────────────────────────────────────
app.get('/health', (_req, res) => res.json({ ok: true, ts: new Date().toISOString() }));
app.get('/',       (_req, res) => res.json({ ok: true, name: 'Telavo License Server v1' }));

// ── ARRANCAR ──────────────────────────────────────────────────────────────────
app.listen(PORT, () => {
  console.log(`✅ Telavo License Server corriendo en puerto ${PORT}`);
  console.log(`📋 Licencias cargadas: ${Object.keys(licenses).length}`);
});
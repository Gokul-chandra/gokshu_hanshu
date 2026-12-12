'use strict';

const path = require('path');
const crypto = require('crypto');
const { promisify } = require('util');
const express = require('express');
const { Pool } = require('pg');

const scrypt = promisify(crypto.scrypt);
const PORT = Number(process.env.PORT) || 3000;
const DATABASE_URL = process.env.DATABASE_URL;

if (!DATABASE_URL) {
  console.error('DATABASE_URL is not set. Check the .env file or your hosting environment variables.');
  if (require.main === module) process.exit(1);
}

// Neon ki connection string ke sslmode/channel_binding hata kar SSL seedha set karte hain
const pool = new Pool({
  connectionString: (DATABASE_URL || '').replace(/\?.*$/, ''),
  ssl: { rejectUnauthorized: true },
  max: 5
});

const SCHEMA = `
CREATE TABLE IF NOT EXISTS accounts (
  id              TEXT PRIMARY KEY,
  email           TEXT UNIQUE NOT NULL,
  password_hash   TEXT NOT NULL,
  mobile          TEXT UNIQUE,
  shop_name       TEXT NOT NULL DEFAULT '',
  owner           TEXT NOT NULL DEFAULT '',
  address         TEXT NOT NULL DEFAULT '',
  city            TEXT NOT NULL DEFAULT '',
  pin             TEXT NOT NULL DEFAULT '',
  map_location    TEXT NOT NULL DEFAULT '',
  manual_location TEXT NOT NULL DEFAULT '',
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
)`;

// Schema ek baar banta hai; agar DB abhi reach na ho to agli request par dobara try hota hai
let schemaReady = null;
function ensureSchema() {
  if (!schemaReady) {
    schemaReady = pool.query(SCHEMA).catch(function (err) {
      schemaReady = null;
      throw err;
    });
  }
  return schemaReady;
}

const EMAIL_RE = /^[^\s@]+@[^\s@]+$/;
const LIMIT = 200;

function clean(value) {
  return typeof value === 'string' ? value.trim().slice(0, LIMIT) : '';
}
function digits(value) {
  return typeof value === 'string' ? value.replace(/\D/g, '') : '';
}

async function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const key = await scrypt(password, salt, 64);
  return salt + ':' + key.toString('hex');
}

async function verifyPassword(password, stored) {
  const parts = stored.split(':');
  const expected = Buffer.from(parts[1], 'hex');
  const actual = await scrypt(password, parts[0], expected.length);
  return crypto.timingSafeEqual(expected, actual);
}

// Password hash kabhi browser ko nahi jata
function toPublic(r) {
  return {
    id: r.id,
    email: r.email,
    mobile: r.mobile || '',
    shopName: r.shop_name,
    owner: r.owner,
    address: r.address,
    city: r.city,
    pin: r.pin,
    map: r.map_location,
    manual: r.manual_location
  };
}

function wrap(fn) {
  return function (req, res, next) {
    Promise.resolve(fn(req, res, next)).catch(next);
  };
}

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '20kb' }));

// Sirf index.html aur styles.css serve hoti hain, poora folder nahi (taaki .env na khule)
app.get('/', function (req, res) {
  res.sendFile(path.join(__dirname, 'index.html'));
});
app.get('/styles.css', function (req, res) {
  res.sendFile(path.join(__dirname, 'styles.css'));
});

app.use('/api', function (req, res, next) {
  res.set('Cache-Control', 'no-store');
  next();
});

// Frontend ko map key aur routing settings server ki env variables se milti hain (repo mein kuch nahi)
app.get('/api/config', function (req, res) {
  res.json({
    mapsKey: process.env.GOOGLE_MAPS_API_KEY || '',
    routingProvider: process.env.ROUTING_PROVIDER || 'OSRM',
    osrmBaseUrl: process.env.OSRM_BASE_URL || 'https://router.project-osrm.org'
  });
});

app.get('/api/health', wrap(async function (req, res) {
  await ensureSchema();
  res.json({ ok: true });
}));

// Account banana ya email/password update karna (id di ho to wahi account update hota hai)
app.post('/api/accounts/save', wrap(async function (req, res) {
  await ensureSchema();
  const email = clean(req.body.email).toLowerCase();
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const id = clean(req.body.id) || null;

  if (!EMAIL_RE.test(email)) {
    return res.status(400).json({ error: 'Please enter a valid email.' });
  }
  if (!password) {
    return res.status(400).json({ error: 'Please enter a password.' });
  }

  const taken = await pool.query(
    'SELECT id FROM accounts WHERE email = $1 AND id IS DISTINCT FROM $2',
    [email, id]
  );
  if (taken.rowCount) {
    return res.status(409).json({ error: 'This email already has an account. Please log in.' });
  }

  const hash = await hashPassword(password);
  if (id) {
    const updated = await pool.query(
      'UPDATE accounts SET email = $2, password_hash = $3, updated_at = now() WHERE id = $1 RETURNING *',
      [id, email, hash]
    );
    if (updated.rowCount) {
      return res.json({ account: toPublic(updated.rows[0]) });
    }
  }

  const created = await pool.query(
    'INSERT INTO accounts (id, email, password_hash) VALUES ($1, $2, $3) RETURNING *',
    [crypto.randomUUID(), email, hash]
  );
  res.status(201).json({ account: toPublic(created.rows[0]) });
}));

// Login: ek email YA ek 10-digit mobile + password
app.post('/api/accounts/login', wrap(async function (req, res) {
  await ensureSchema();
  const raw = clean(req.body.identifier);
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  const fail = { error: 'Email/mobile or password is incorrect.' };

  if (!raw || !password) {
    return res.status(401).json(fail);
  }

  let result;
  if (raw.indexOf('@') > -1) {
    result = await pool.query('SELECT * FROM accounts WHERE email = $1', [raw.toLowerCase()]);
  } else if (digits(raw).length === 10) {
    result = await pool.query('SELECT * FROM accounts WHERE mobile = $1', [digits(raw)]);
  } else {
    return res.status(401).json(fail);
  }

  if (!result.rowCount) {
    return res.status(401).json(fail);
  }
  const row = result.rows[0];
  if (!(await verifyPassword(password, row.password_hash))) {
    return res.status(401).json(fail);
  }
  res.json({ account: toPublic(row) });
}));

app.get('/api/accounts/:id', wrap(async function (req, res) {
  await ensureSchema();
  const result = await pool.query('SELECT * FROM accounts WHERE id = $1', [clean(req.params.id)]);
  if (!result.rowCount) {
    return res.status(404).json({ error: 'Account not found.' });
  }
  res.json({ account: toPublic(result.rows[0]) });
}));

// Shop registration: mobile number aur shop details account mein save hoti hain
app.put('/api/accounts/:id/shop', wrap(async function (req, res) {
  await ensureSchema();
  const id = clean(req.params.id);
  const mobile = digits(req.body.mobile);

  if (mobile.length !== 10) {
    return res.status(400).json({ error: 'Please enter a valid 10-digit mobile number.' });
  }

  const taken = await pool.query(
    'SELECT id FROM accounts WHERE mobile = $1 AND id <> $2',
    [mobile, id]
  );
  if (taken.rowCount) {
    return res.status(409).json({ error: 'This mobile number is already linked to an account.' });
  }

  const updated = await pool.query(
    `UPDATE accounts SET
       mobile = $2, shop_name = $3, owner = $4, address = $5, city = $6,
       pin = $7, map_location = $8, manual_location = $9, updated_at = now()
     WHERE id = $1 RETURNING *`,
    [
      id, mobile,
      clean(req.body.shopName), clean(req.body.owner), clean(req.body.address),
      clean(req.body.city), clean(req.body.pin), clean(req.body.map), clean(req.body.manual)
    ]
  );
  if (!updated.rowCount) {
    return res.status(404).json({ error: 'Account not found. Please log in again.' });
  }
  res.json({ account: toPublic(updated.rows[0]) });
}));

app.use('/api', function (req, res) {
  res.status(404).json({ error: 'Route not found.' });
});

// eslint-disable-next-line no-unused-vars
app.use(function (err, req, res, next) {
  if (err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Data is not in the correct format.' });
  }
  if (err.code === '23505') {
    return res.status(409).json({ error: 'This email or mobile is already linked to an account.' });
  }
  console.error('Server error:', err.message);
  res.status(500).json({ error: 'Server error. Please try again shortly.' });
});

module.exports = app;

// Render par "node server.js" se direct chalta hai; Vercel par api/index.js ise import karta hai
if (require.main === module) {
  app.listen(PORT, function () {
    console.log('Gokshu server is running at: http://localhost:' + PORT);
    ensureSchema()
      .then(function () { console.log('Database ready (accounts table).'); })
      .catch(function (err) { console.error('Could not connect to the database:', err.message); });
  });
}

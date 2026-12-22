const express = require('express');
const { Pool } = require('pg');
const cors = require('cors');
const crypto = require('crypto');
const nodemailer = require('nodemailer');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const FREE_DOC_LIMIT = 5;
const IS_PRODUCTION = process.env.NODE_ENV === 'production';

const PLANS = {
  monthly: {
    id: 'monthly',
    label: 'Monthly Unlimited',
    amount: Number(process.env.FLW_MONTHLY_AMOUNT || 2500),
    currency: (process.env.FLW_CURRENCY || 'NGN').toUpperCase(),
    days: 30
  },
  yearly: {
    id: 'yearly',
    label: 'Yearly Unlimited',
    amount: Number(process.env.FLW_YEARLY_AMOUNT || 25000),
    currency: (process.env.FLW_CURRENCY || 'NGN').toUpperCase(),
    days: 365
  }
};

function validateProductionConfig() {
  if (!IS_PRODUCTION) return;

  const missing = [];
  if (!process.env.DATABASE_URL) missing.push('DATABASE_URL');
  if (!process.env.SESSION_SECRET || process.env.SESSION_SECRET.length < 32) {
    missing.push('SESSION_SECRET (at least 32 characters)');
  }
  if (!process.env.FLW_WEBHOOK_HASH) missing.push('FLW_WEBHOOK_HASH');
  if (!process.env.FLW_SECRET_KEY) missing.push('FLW_SECRET_KEY');
  if (!process.env.FLW_PUBLIC_KEY) missing.push('FLW_PUBLIC_KEY');
  if (!process.env.SMTP_HOST) missing.push('SMTP_HOST');
  if (!process.env.SMTP_USER) missing.push('SMTP_USER');
  if (!process.env.SMTP_PASS) missing.push('SMTP_PASS');
  if (!process.env.SMTP_FROM) missing.push('SMTP_FROM');

  if (missing.length > 0) {
    console.error('Startup failed. Missing required production environment variables:', missing.join(', '));
    process.exit(1);
  }
}

validateProductionConfig();

const SESSION_SECRET =
  process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

app.disable('x-powered-by');
app.use(cors());
app.use(express.json({ limit: '8mb' }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false
});

function createMailer() {
  const host = process.env.SMTP_HOST;
  const user = process.env.SMTP_USER;
  const pass = process.env.SMTP_PASS;
  if (!host || !user || !pass) return null;

  const port = Number(process.env.SMTP_PORT || 587);
  const secure = process.env.SMTP_SECURE === 'true' || port === 465;

  return nodemailer.createTransport({
    host,
    port,
    secure,
    auth: { user, pass }
  });
}

const mailer = createMailer();

// Simple in-memory rate limiter for auth endpoints
const rateBuckets = new Map();
function rateLimitAuth(req, res, next) {
  const ip = req.ip || req.socket?.remoteAddress || 'unknown';
  const key = `${ip}:${req.path}`;
  const now = Date.now();
  const windowMs = 15 * 60 * 1000;
  const maxHits = 30;

  const entry = rateBuckets.get(key);
  if (!entry || entry.resetAt <= now) {
    rateBuckets.set(key, { count: 1, resetAt: now + windowMs });
    return next();
  }
  if (entry.count >= maxHits) {
    return res.status(429).json({ error: 'Too many requests. Please try again later.' });
  }
  entry.count += 1;
  return next();
}

function hashLegacySha256(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function hashPasswordScrypt(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `scrypt:${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== 'string') {
    return { valid: false, needsUpgrade: false };
  }

  if (storedHash.startsWith('scrypt:')) {
    const parts = storedHash.split(':');
    if (parts.length !== 3) return { valid: false, needsUpgrade: false };
    const [, salt, expectedHex] = parts;
    const derivedBuf = crypto.scryptSync(String(password), salt, 64);
    const expectedBuf = Buffer.from(expectedHex, 'hex');
    if (derivedBuf.length !== expectedBuf.length) {
      return { valid: false, needsUpgrade: false };
    }
    return {
      valid: crypto.timingSafeEqual(derivedBuf, expectedBuf),
      needsUpgrade: false
    };
  }

  // Legacy SHA-256 compatibility with constant-time comparison
  const legacyHex = hashLegacySha256(password);
  const a = Buffer.from(legacyHex, 'utf8');
  const b = Buffer.from(storedHash, 'utf8');
  if (a.length !== b.length) return { valid: false, needsUpgrade: false };
  const valid = crypto.timingSafeEqual(a, b);
  return { valid, needsUpgrade: valid };
}

function hashResetCode(code) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(code), salt, 32).toString('hex');
  return `scrypt:${salt}:${derived}`;
}

function verifyResetCode(code, storedHash) {
  if (!storedHash || typeof storedHash !== 'string') return false;
  if (storedHash.startsWith('scrypt:')) {
    const parts = storedHash.split(':');
    if (parts.length !== 3) return false;
    const [, salt, expectedHex] = parts;
    const derivedBuf = crypto.scryptSync(String(code), salt, 32);
    const expectedBuf = Buffer.from(expectedHex, 'hex');
    if (derivedBuf.length !== expectedBuf.length) return false;
    return crypto.timingSafeEqual(derivedBuf, expectedBuf);
  }
  const legacyHex = hashLegacySha256(code);
  const a = Buffer.from(legacyHex, 'utf8');
  const b = Buffer.from(storedHash, 'utf8');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

function constantTimeEquals(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function createToken(userId) {
  const payload = Buffer.from(
    JSON.stringify({ userId, exp: Date.now() + 7 * 24 * 60 * 60 * 1000 })
  ).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(authHeader) {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7).trim();
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  if (!constantTimeEquals(sig, expectedSig)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data.userId || typeof data.exp !== 'number' || data.exp < Date.now()) return null;
    return data.userId;
  } catch {
    return null;
  }
}

async function requireAuth(req, res, next) {
  const userId = verifyToken(req.headers.authorization);
  if (!userId) {
    return res.status(401).json({ error: 'Please login first.' });
  }
  req.userId = userId;
  next();
}

function isSubscriptionActive(user) {
  if (!user) return false;
  if (Number(user.is_paid) !== 1) return false;
  if (!user.subscription_expires_at) return true;
  return new Date(user.subscription_expires_at).getTime() > Date.now();
}

function sanitizeUser(row) {
  const user = { ...row };
  delete user.password_hash;
  delete user.reset_code_hash;
  user.has_active_sub = isSubscriptionActive(user);
  return user;
}

async function safeAlter(sql) {
  try {
    await pool.query(sql);
  } catch (err) {
    console.warn('Migration notice:', err.message);
  }
}

async function initDatabase() {
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS users (
        id SERIAL PRIMARY KEY,
        full_name TEXT NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        biz_name TEXT NOT NULL,
        biz_contact TEXT DEFAULT '',
        biz_address TEXT DEFAULT '',
        logo_url TEXT DEFAULT '',
        currency TEXT DEFAULT '₦',
        is_paid INTEGER DEFAULT 0,
        plan_type TEXT DEFAULT '',
        subscription_expires_at TIMESTAMP NULL,
        reset_code_hash TEXT DEFAULT '',
        reset_code_expires TIMESTAMP NULL,
        font_family TEXT DEFAULT 'sans-serif',
        font_size TEXT DEFAULT '13px',
        text_color TEXT DEFAULT '#0f172a',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

    const userAlters = [
      `ALTER TABLE users ADD COLUMN IF NOT EXISTS logo_url TEXT DEFAULT ''`,
      `ALTER TABLE users ADD COLUMN IF NOT EXISTS currency TEXT DEFAULT '₦'`,
      `ALTER TABLE users ADD COLUMN IF NOT EXISTS is_paid INTEGER DEFAULT 0`,
      `ALTER TABLE users ADD COLUMN IF NOT EXISTS plan_type TEXT DEFAULT ''`,
      `ALTER TABLE users ADD COLUMN IF NOT EXISTS subscription_expires_at TIMESTAMP NULL`,
      `ALTER TABLE users ADD COLUMN IF NOT EXISTS reset_code_hash TEXT DEFAULT ''`,
      `ALTER TABLE users ADD COLUMN IF NOT EXISTS reset_code_expires TIMESTAMP NULL`,
      `ALTER TABLE users ADD COLUMN IF NOT EXISTS font_family TEXT DEFAULT 'sans-serif'`,
      `ALTER TABLE users ADD COLUMN IF NOT EXISTS font_size TEXT DEFAULT '13px'`,
      `ALTER TABLE users ADD COLUMN IF NOT EXISTS text_color TEXT DEFAULT '#0f172a'`
    ];
    for (const q of userAlters) {
      await safeAlter(q);
    }

    await pool.query(`
      CREATE TABLE IF NOT EXISTS documents (
        id SERIAL PRIMARY KEY,
        user_id INTEGER,
        doc_number TEXT NOT NULL,
        doc_type TEXT NOT NULL,
        currency TEXT NOT NULL,
        seller_name TEXT DEFAULT '',
        biz_name TEXT NOT NULL,
        biz_contact TEXT DEFAULT '',
        biz_address TEXT DEFAULT '',
        logo_url TEXT DEFAULT '',
        cust_name TEXT DEFAULT '',
        cust_contact TEXT DEFAULT '',
        doc_date TEXT NOT NULL,
        items_json TEXT NOT NULL,
        grand_total REAL NOT NULL,
        signature_data TEXT DEFAULT '',
        notes TEXT DEFAULT '',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

    const docAlters = [
      `ALTER TABLE documents ADD COLUMN IF NOT EXISTS user_id INTEGER`,
      `ALTER TABLE documents ADD COLUMN IF NOT EXISTS seller_name TEXT DEFAULT ''`,
      `ALTER TABLE documents ADD COLUMN IF NOT EXISTS logo_url TEXT DEFAULT ''`,
      `ALTER TABLE documents ADD COLUMN IF NOT EXISTS signature_data TEXT DEFAULT ''`,
      `ALTER TABLE documents ADD COLUMN IF NOT EXISTS notes TEXT DEFAULT ''`
    ];
    for (const q of docAlters) {
      await safeAlter(q);
    }

    await pool.query(`
      CREATE TABLE IF NOT EXISTS customers (
        id SERIAL PRIMARY KEY,
        user_id INTEGER,
        name TEXT NOT NULL,
        contact TEXT DEFAULT '',
        address TEXT DEFAULT '',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS payment_transactions (
        id SERIAL PRIMARY KEY,
        tx_ref TEXT UNIQUE NOT NULL,
        flw_transaction_id TEXT DEFAULT '',
        user_id INTEGER,
        plan_type TEXT NOT NULL,
        amount REAL NOT NULL,
        currency TEXT NOT NULL,
        status TEXT DEFAULT 'successful',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

    console.log('PostgreSQL tables ready.');
  } catch (err) {
    console.error('Database initialization error:', err.message);
  }
}

async function activateUserPlan(userId, planKey, txRef, flwTransactionId, amount, currency) {
  const plan = PLANS[planKey] || PLANS.monthly;
  const currentRes = await pool.query(
    'SELECT subscription_expires_at FROM users WHERE id = $1',
    [userId]
  );
  if (currentRes.rows.length === 0) return null;

  const existingExp = currentRes.rows[0].subscription_expires_at
    ? new Date(currentRes.rows[0].subscription_expires_at).getTime()
    : 0;
  const baseTime = Math.max(Date.now(), existingExp);
  const newExpiresAt = new Date(baseTime + plan.days * 24 * 60 * 60 * 1000);

  await pool.query(
    `UPDATE users
     SET is_paid = 1, plan_type = $1, subscription_expires_at = $2
     WHERE id = $3`,
    [plan.id, newExpiresAt.toISOString(), userId]
  );

  await pool.query(
    `INSERT INTO payment_transactions (tx_ref, flw_transaction_id, user_id, plan_type, amount, currency, status)
     VALUES ($1, $2, $3, $4, $5, $6, 'successful')
     ON CONFLICT (tx_ref) DO NOTHING`,
    [txRef, String(flwTransactionId || ''), userId, plan.id, Number(amount || plan.amount), currency || plan.currency]
  );

  const updatedUser = await pool.query(
    `SELECT id, full_name, email, biz_name, biz_contact, biz_address, logo_url, currency,
            is_paid, plan_type, subscription_expires_at, font_family, font_size, text_color
     FROM users WHERE id = $1`,
    [userId]
  );
  return updatedUser.rows[0];
}

async function verifyFlutterwaveTransaction(transactionId) {
  const secretKey = process.env.FLW_SECRET_KEY;
  if (!secretKey) {
    throw new Error('FLW_SECRET_KEY is not configured on the server.');
  }
  if (!transactionId) {
    throw new Error('Missing Flutterwave transaction_id.');
  }

  const response = await fetch(
    `https://api.flutterwave.com/v3/transactions/${encodeURIComponent(String(transactionId))}/verify`,
    {
      method: 'GET',
      headers: {
        Authorization: `Bearer ${secretKey}`,
        'Content-Type': 'application/json'
      }
    }
  );

  const data = await response.json();
  if (!response.ok || data.status !== 'success' || !data.data) {
    throw new Error(data.message || 'Flutterwave verification failed.');
  }
  return data.data;
}

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', version: '1.1.0' });
});

app.get('/api/billing/config', (req, res) => {
  res.json({
    public_key: process.env.FLW_PUBLIC_KEY || '',
    plans: PLANS
  });
});

app.post('/api/auth/register', rateLimitAuth, async (req, res) => {
  const { full_name, email, password, biz_name, biz_contact, biz_address, logo_url, currency } = req.body || {};
  if (!full_name || !email || !password || !biz_name) {
    return res.status(400).json({ error: 'Please fill in your name, email, password, and business name.' });
  }
  if (String(password).length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters.' });
  }

  const normalizedEmail = String(email).trim().toLowerCase();
  try {
    const existing = await pool.query('SELECT id FROM users WHERE LOWER(email) = $1', [normalizedEmail]);
    if (existing.rows.length > 0) {
      return res.status(409).json({ error: 'Account already exists with this email. Please login.' });
    }

    const inserted = await pool.query(
      `INSERT INTO users (full_name, email, password_hash, biz_name, biz_contact, biz_address, logo_url, currency, is_paid)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 0)
       RETURNING id`,
      [
        String(full_name).trim(),
        normalizedEmail,
        hashPasswordScrypt(password),
        String(biz_name).trim(),
        String(biz_contact || '').trim(),
        String(biz_address || '').trim(),
        typeof logo_url === 'string' ? logo_url : '',
        currency || '₦'
      ]
    );

    const newId = inserted.rows[0].id;
    const userRes = await pool.query('SELECT * FROM users WHERE id = $1', [newId]);
    const user = sanitizeUser(userRes.rows[0]);
    const token = createToken(user.id);

    res.status(201).json({
      token,
      user,
      docs_used: 0,
      free_limit: FREE_DOC_LIMIT
    });
  } catch (err) {
    res.status(500).json({ error: 'Registration failed. Please try again.' });
  }
});

app.post('/api/auth/login', rateLimitAuth, async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }

  const normalizedEmail = String(email).trim().toLowerCase();
  try {
    const result = await pool.query('SELECT * FROM users WHERE LOWER(email) = $1', [normalizedEmail]);
    if (result.rows.length === 0) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const row = result.rows[0];
    const check = verifyPassword(password, row.password_hash);
    if (!check.valid) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    if (check.needsUpgrade) {
      const upgradedHash = hashPasswordScrypt(password);
      await pool.query('UPDATE users SET password_hash = $1 WHERE id = $2', [upgradedHash, row.id]);
      row.password_hash = upgradedHash;
    }

    const user = sanitizeUser(row);
    const countRes = await pool.query('SELECT COUNT(*) AS count FROM documents WHERE user_id = $1', [user.id]);
    const docsUsed = parseInt(countRes.rows[0].count, 10);
    const token = createToken(user.id);

    res.json({
      token,
      user,
      docs_used: docsUsed,
      free_limit: FREE_DOC_LIMIT
    });
  } catch (err) {
    res.status(500).json({ error: 'Login failed. Please try again.' });
  }
});

app.post('/api/auth/forgot-password', rateLimitAuth, async (req, res) => {
  const { email } = req.body || {};
  if (!email) {
    return res.status(400).json({ error: 'Please enter your account email.' });
  }

  const normalizedEmail = String(email).trim().toLowerCase();
  try {
    const found = await pool.query('SELECT id, email FROM users WHERE LOWER(email) = $1', [normalizedEmail]);
    if (found.rows.length === 0) {
      return res.status(200).json({
        message: 'If an account with that email exists, a password reset code has been sent.'
      });
    }

    const code = String(crypto.randomInt(100000, 1000000));
    const codeHash = hashResetCode(code);
    const expiresAt = new Date(Date.now() + 20 * 60 * 1000).toISOString();

    await pool.query(
      'UPDATE users SET reset_code_hash = $1, reset_code_expires = $2 WHERE id = $3',
      [codeHash, expiresAt, found.rows[0].id]
    );

    if (mailer) {
      await mailer.sendMail({
        from: process.env.SMTP_FROM || process.env.SMTP_USER,
        to: found.rows[0].email,
        subject: 'QuickReceipt Global — Password Reset Code',
        text: `Your password reset code is ${code}. It expires in 20 minutes.`,
        html: `<p>Your <strong>QuickReceipt Global</strong> password reset code is:</p><p style="font-size:20px;font-weight:bold;letter-spacing:3px;">${code}</p><p>This code expires in 20 minutes.</p>`
      });

      return res.json({
        message: 'Password reset code sent to your email address.'
      });
    }

    if (IS_PRODUCTION) {
      return res.status(500).json({ error: 'Email service is not configured on the server.' });
    }

    return res.json({
      message: 'Reset code generated for development (valid for 20 minutes).',
      reset_code: code
    });
  } catch (err) {
    console.error('Forgot password error:', err.message);
    res.status(500).json({ error: 'Could not process password reset request.' });
  }
});

app.post('/api/auth/reset-password', rateLimitAuth, async (req, res) => {
  const { email, code, new_password } = req.body || {};
  if (!email || !code || !new_password || String(new_password).length < 6) {
    return res.status(400).json({
      error: 'Provide email, reset code, and a new password (at least 6 characters).'
    });
  }

  const normalizedEmail = String(email).trim().toLowerCase();
  try {
    const userRes = await pool.query('SELECT * FROM users WHERE LOWER(email) = $1', [normalizedEmail]);
    if (userRes.rows.length === 0) {
      return res.status(400).json({ error: 'Invalid or expired reset code.' });
    }

    const u = userRes.rows[0];
    const notExpired = u.reset_code_expires && new Date(u.reset_code_expires).getTime() > Date.now();
    if (!u.reset_code_hash || !notExpired || !verifyResetCode(String(code).trim(), u.reset_code_hash)) {
      return res.status(400).json({ error: 'Invalid or expired reset code.' });
    }

    await pool.query(
      `UPDATE users
       SET password_hash = $1, reset_code_hash = '', reset_code_expires = NULL
       WHERE id = $2`,
      [hashPasswordScrypt(new_password), u.id]
    );

    res.json({ message: 'Password updated successfully. You can now login with your new password.' });
  } catch (err) {
    res.status(500).json({ error: 'Could not reset password.' });
  }
});

app.get('/api/me', requireAuth, async (req, res) => {
  try {
    const userRes = await pool.query('SELECT * FROM users WHERE id = $1', [req.userId]);
    if (userRes.rows.length === 0) {
      return res.status(404).json({ error: 'User not found.' });
    }
    const user = sanitizeUser(userRes.rows[0]);
    const countRes = await pool.query('SELECT COUNT(*) AS count FROM documents WHERE user_id = $1', [req.userId]);
    const docsUsed = parseInt(countRes.rows[0].count, 10);

    res.json({
      user,
      docs_used: docsUsed,
      free_limit: FREE_DOC_LIMIT
    });
  } catch (err) {
    res.status(500).json({ error: 'Could not load profile.' });
  }
});

app.put('/api/profile/style', requireAuth, async (req, res) => {
  const { font_family, font_size, text_color, biz_name, biz_contact, biz_address, logo_url, currency } = req.body || {};
  try {
    await pool.query(
      `UPDATE users
       SET font_family = COALESCE($1, font_family),
           font_size = COALESCE($2, font_size),
           text_color = COALESCE($3, text_color),
           biz_name = COALESCE($4, biz_name),
           biz_contact = COALESCE($5, biz_contact),
           biz_address = COALESCE($6, biz_address),
           logo_url = COALESCE($7, logo_url),
           currency = COALESCE($8, currency)
       WHERE id = $9`,
      [
        font_family || null,
        font_size || null,
        text_color || null,
        biz_name !== undefined ? String(biz_name).trim() : null,
        biz_contact !== undefined ? String(biz_contact).trim() : null,
        biz_address !== undefined ? String(biz_address).trim() : null,
        logo_url !== undefined ? logo_url : null,
        currency || null,
        req.userId
      ]
    );
    const updated = await pool.query('SELECT * FROM users WHERE id = $1', [req.userId]);
    const user = sanitizeUser(updated.rows[0]);
    res.json({ message: 'Style & business settings saved.', user });
  } catch (err) {
    res.status(500).json({ error: 'Could not update profile settings.' });
  }
});

app.get('/api/customers', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT id, name, contact, address FROM customers WHERE user_id = $1 ORDER BY id DESC LIMIT 300',
      [req.userId]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Could not fetch customers.' });
  }
});

app.post('/api/customers', requireAuth, async (req, res) => {
  const { name, contact, address } = req.body || {};
  if (!name || !String(name).trim()) {
    return res.status(400).json({ error: 'Customer or client name is required.' });
  }
  try {
    const inserted = await pool.query(
      `INSERT INTO customers (user_id, name, contact, address)
       VALUES ($1, $2, $3, $4)
       RETURNING id, name, contact, address`,
      [req.userId, String(name).trim(), String(contact || '').trim(), String(address || '').trim()]
    );
    res.status(201).json(inserted.rows[0]);
  } catch (err) {
    res.status(500).json({ error: 'Could not save customer.' });
  }
});

app.post('/api/billing/verify', requireAuth, async (req, res) => {
  const { transaction_id, tx_ref, plan_type } = req.body || {};
  try {
    const txData = await verifyFlutterwaveTransaction(transaction_id);
    const planKey = PLANS[plan_type]
      ? plan_type
      : (txData.meta && PLANS[txData.meta.plan_type] ? txData.meta.plan_type : 'monthly');
    const expectedPlan = PLANS[planKey];

    if (
      txData.status !== 'successful' ||
      Number(txData.amount) < expectedPlan.amount ||
      String(txData.currency || '').toUpperCase() !== expectedPlan.currency
    ) {
      return res.status(400).json({ error: 'Payment amount or status did not match the selected plan.' });
    }

    const updatedRow = await activateUserPlan(
      req.userId,
      planKey,
      txData.tx_ref || tx_ref || `FLW-${transaction_id}`,
      transaction_id,
      txData.amount,
      txData.currency
    );

    const user = updatedRow ? sanitizeUser(updatedRow) : null;
    res.json({
      message: `${expectedPlan.label} activated successfully.`,
      user
    });
  } catch (err) {
    res.status(400).json({ error: err.message || 'Verification failed.' });
  }
});

app.post('/api/webhooks/flutterwave', async (req, res) => {
  try {
    const expectedHash = process.env.FLW_WEBHOOK_HASH;
    const receivedHash = req.headers['verif-hash'];

    if (IS_PRODUCTION && !expectedHash) {
      return res.status(500).json({ error: 'Webhook hash not configured.' });
    }
    if (expectedHash && !constantTimeEquals(String(receivedHash || ''), String(expectedHash))) {
      return res.status(401).json({ error: 'Invalid webhook signature.' });
    }

    const event = req.body && req.body.event;
    const payload = req.body && req.body.data;

    if (event === 'charge.completed' && payload && payload.status === 'successful') {
      const verified = await verifyFlutterwaveTransaction(payload.id);
      if (verified.status !== 'successful') {
        return res.status(200).json({ received: true, status: 'not_successful' });
      }

      const meta = verified.meta || payload.meta || {};
      let userId = meta.user_id ? parseInt(meta.user_id, 10) : null;

      if (!userId && verified.customer && verified.customer.email) {
        const uLookup = await pool.query(
          'SELECT id FROM users WHERE LOWER(email) = LOWER($1)',
          [verified.customer.email]
        );
        if (uLookup.rows.length > 0) {
          userId = uLookup.rows[0].id;
        }
      }

      const planKey = PLANS[meta.plan_type]
        ? meta.plan_type
        : (Number(verified.amount) >= PLANS.yearly.amount ? 'yearly' : 'monthly');

      if (userId) {
        await activateUserPlan(
          userId,
          planKey,
          verified.tx_ref || payload.tx_ref || `WH-${payload.id}`,
          payload.id,
          verified.amount,
          verified.currency
        );
      }
    }

    return res.status(200).json({ received: true });
  } catch (err) {
    console.error('Webhook error:', err.message);
    return res.status(200).json({ received: true, note: 'Handled with warning.' });
  }
});

app.post('/api/documents', requireAuth, async (req, res) => {
  const { doc_number, doc_type, cust_name, cust_contact, doc_date, items, grand_total, signature_data, notes } = req.body || {};

  if (!doc_number || !doc_type || !Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ error: 'Enter document details and at least one item.' });
  }

  try {
    const userRes = await pool.query('SELECT * FROM users WHERE id = $1', [req.userId]);
    if (userRes.rows.length === 0) {
      return res.status(404).json({ error: 'User account not found.' });
    }
    const user = userRes.rows[0];
    const activeSub = isSubscriptionActive(user);

    const countRes = await pool.query('SELECT COUNT(*) AS count FROM documents WHERE user_id = $1', [req.userId]);
    const docsUsed = parseInt(countRes.rows[0].count, 10);

    if (!activeSub && docsUsed >= FREE_DOC_LIMIT) {
      return res.status(402).json({
        error: 'Free limit reached. Upgrade to a Monthly or Yearly plan to continue.',
        payment_required: true,
        docs_used: docsUsed,
        free_limit: FREE_DOC_LIMIT
      });
    }

    const sql = `
      INSERT INTO documents (
        user_id, doc_number, doc_type, currency, seller_name, biz_name, biz_contact, biz_address,
        logo_url, cust_name, cust_contact, doc_date, items_json, grand_total, signature_data, notes
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16)
      RETURNING *
    `;

    const params = [
      req.userId,
      String(doc_number).trim(),
      String(doc_type).trim(),
      user.currency || '₦',
      user.full_name || '',
      user.biz_name,
      user.biz_contact || '',
      user.biz_address || '',
      user.logo_url || '',
      String(cust_name || '').trim(),
      String(cust_contact || '').trim(),
      doc_date || new Date().toISOString().split('T')[0],
      JSON.stringify(items),
      Number.isFinite(Number(grand_total)) ? Number(grand_total) : 0,
      signature_data || '',
      String(notes || '').trim()
    ];

    const result = await pool.query(sql, params);
    res.status(201).json({
      message: 'Saved to History.',
      document: result.rows[0],
      docs_used: docsUsed + 1,
      free_limit: FREE_DOC_LIMIT
    });
  } catch (err) {
    res.status(500).json({ error: 'Could not save document.' });
  }
});

app.get('/api/documents', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT * FROM documents WHERE user_id = $1 ORDER BY id DESC LIMIT 200',
      [req.userId]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: 'Could not load documents.' });
  }
});

app.use(express.static(path.join(__dirname)));

initDatabase().then(() => {
  app.listen(PORT, () => {
    console.log(`QuickReceipt Global Server running on port ${PORT}`);
  });
});

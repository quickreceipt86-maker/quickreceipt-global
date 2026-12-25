const express = require('express');
const { Pool } = require('pg');
const cors = require('cors');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const FREE_DOC_LIMIT = 5;

const PLANS = {
  monthly: {
    id: 'monthly',
    label: 'Monthly Unlimited',
    amount: Number(process.env.FLW_MONTHLY_AMOUNT || 3500),
    currency: process.env.FLW_CURRENCY || 'NGN',
    payment_plan_id: process.env.FLW_MONTHLY_PLAN_ID || '',
    days: 30
  },
  yearly: {
    id: 'yearly',
    label: 'Yearly Unlimited',
    amount: Number(process.env.FLW_YEARLY_AMOUNT || 35000),
    currency: process.env.FLW_CURRENCY || 'NGN',
    payment_plan_id: process.env.FLW_YEARLY_PLAN_ID || '',
    days: 365
  }
};

app.use(cors());
app.use(express.json({ limit: '5mb' }));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false,
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 10000
});

function hashPassword(password) {
  return crypto.createHash('sha256').update(String(password)).digest('hex');
}

function createToken(userId) {
  const payload = Buffer.from(
    JSON.stringify({ userId, exp: Date.now() + 7 * 24 * 60 * 60 * 1000 })
  ).toString('base64url');
  const secret = process.env.SESSION_SECRET || 'quickreceipt-secret-key';
  const sig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(authHeader) {
  if (!authHeader || !authHeader.startsWith('Bearer ')) return null;
  const token = authHeader.slice(7);
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const secret = process.env.SESSION_SECRET || 'quickreceipt-secret-key';
  const expectedSig = crypto.createHmac('sha256', secret).update(payload).digest('base64url');
  if (sig !== expectedSig) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data.userId || data.exp < Date.now()) return null;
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
        currency TEXT DEFAULT '$',
        is_paid INTEGER DEFAULT 0,
        plan_type TEXT DEFAULT '',
        billing_mode TEXT DEFAULT 'auto',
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
      `ALTER TABLE users ADD COLUMN IF NOT EXISTS currency TEXT DEFAULT '$'`,
      `ALTER TABLE users ADD COLUMN IF NOT EXISTS is_paid INTEGER DEFAULT 0`,
      `ALTER TABLE users ADD COLUMN IF NOT EXISTS plan_type TEXT DEFAULT ''`,
      `ALTER TABLE users ADD COLUMN IF NOT EXISTS billing_mode TEXT DEFAULT 'auto'`,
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
      `ALTER TABLE documents ADD COLUMN IF NOT EXISTS notes TEXT DEFAULT ''`,
      `CREATE INDEX IF NOT EXISTS idx_documents_user_id ON documents(user_id)`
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
        billing_mode TEXT DEFAULT 'auto',
        amount REAL NOT NULL,
        currency TEXT NOT NULL,
        status TEXT DEFAULT 'successful',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

    await safeAlter(`ALTER TABLE payment_transactions ADD COLUMN IF NOT EXISTS billing_mode TEXT DEFAULT 'auto'`);

    console.log('PostgreSQL tables ready.');
  } catch (err) {
    console.error('Database initialization error:', err.message);
  }
}

async function activateUserPlan(userId, planKey, txRef, flwTransactionId, amount, currency, billingMode = 'auto') {
  const plan = PLANS[planKey] || PLANS.monthly;
  const normalizedMode = billingMode === 'once' ? 'once' : 'auto';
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
     SET is_paid = 1, plan_type = $1, billing_mode = $2, subscription_expires_at = $3
     WHERE id = $4`,
    [plan.id, normalizedMode, newExpiresAt.toISOString(), userId]
  );

  await pool.query(
    `INSERT INTO payment_transactions (tx_ref, flw_transaction_id, user_id, plan_type, billing_mode, amount, currency, status)
     VALUES ($1, $2, $3, $4, $5, $6, $7, 'successful')
     ON CONFLICT (tx_ref) DO NOTHING`,
    [txRef, String(flwTransactionId || ''), userId, plan.id, normalizedMode, Number(amount || plan.amount), currency || plan.currency]
  );

  const updatedUser = await pool.query(
    `SELECT id, full_name, email, biz_name, biz_contact, biz_address, logo_url, currency,
            is_paid, plan_type, billing_mode, subscription_expires_at, font_family, font_size, text_color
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
    `https://api.flutterwave.com/v3/transactions/${encodeURIComponent(transactionId)}/verify`,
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

// Health check
app.get('/api/health', (req, res) => {
  res.json({ ok: true, time: new Date().toISOString() });
});

// PWA files with proper headers
app.get('/manifest.json', (req, res) => {
  res.setHeader('Content-Type', 'application/manifest+json; charset=utf-8');
  res.setHeader('Cache-Control', 'public, max-age=3600');
  res.sendFile(path.join(__dirname, 'manifest.json'));
});

app.get('/sw.js', (req, res) => {
  res.setHeader('Content-Type', 'application/javascript; charset=utf-8');
  res.setHeader('Service-Worker-Allowed', '/');
  res.setHeader('Cache-Control', 'no-cache');
  res.sendFile(path.join(__dirname, 'sw.js'));
});

app.get('/icon-192.jpeg', (req, res) => {
  const filePath = path.join(__dirname, 'icon-192.jpeg');
  if (!fs.existsSync(filePath)) return res.status(404).end();
  res.setHeader('Content-Type', 'image/jpeg');
  res.setHeader('Cache-Control', 'public, max-age=86400');
  res.sendFile(filePath);
});

app.get('/icon-512.jpeg', (req, res) => {
  const filePath = path.join(__dirname, 'icon-512.jpeg');
  if (!fs.existsSync(filePath)) return res.status(404).end();
  res.setHeader('Content-Type', 'image/jpeg');
  res.setHeader('Cache-Control', 'public, max-age=86400');
  res.sendFile(filePath);
});

app.get('/api/billing/config', (req, res) => {
  res.json({
    public_key: process.env.FLW_PUBLIC_KEY || '',
    plans: PLANS
  });
});

app.post('/api/auth/register', async (req, res) => {
  const { full_name, email, password, biz_name, biz_contact, biz_address, logo_url, currency } = req.body;
  if (!full_name || !email || !password || !biz_name) {
    return res.status(400).json({ error: 'Please fill in your name, email, password, and business name.' });
  }

  const normalizedEmail = email.trim().toLowerCase();
  try {
    const existing = await pool.query('SELECT id FROM users WHERE LOWER(email) = $1', [normalizedEmail]);
    if (existing.rows.length > 0) {
      return res.status(409).json({ error: 'Account already exists with this email. Please login.' });
    }

    const inserted = await pool.query(
      `INSERT INTO users (full_name, email, password_hash, biz_name, biz_contact, biz_address, logo_url, currency, is_paid)
       VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 0)
       RETURNING id, full_name, email, biz_name, biz_contact, biz_address, logo_url, currency,
                 is_paid, plan_type, billing_mode, subscription_expires_at, font_family, font_size, text_color`,
      [
        full_name.trim(),
        normalizedEmail,
        hashPassword(password),
        biz_name.trim(),
        (biz_contact || '').trim(),
        (biz_address || '').trim(),
        logo_url || '',
        currency || '$'
      ]
    );

    const user = { ...inserted.rows[0] };
    user.has_active_sub = isSubscriptionActive(user);

    const token = createToken(user.id);
    res.status(201).json({
      token,
      user,
      docs_used: 0,
      free_limit: FREE_DOC_LIMIT
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }

  const normalizedEmail = email.trim().toLowerCase();
  try {
    const result = await pool.query('SELECT * FROM users WHERE LOWER(email) = $1', [normalizedEmail]);

    if (result.rows.length === 0 || result.rows[0].password_hash !== hashPassword(password)) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const user = { ...result.rows[0] };
    delete user.password_hash;
    delete user.reset_code_hash;
    user.has_active_sub = isSubscriptionActive(user);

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
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/forgot-password', async (req, res) => {
  const { email } = req.body;
  if (!email) {
    return res.status(400).json({ error: 'Please enter your account email.' });
  }
  const normalizedEmail = email.trim().toLowerCase();
  try {
    const found = await pool.query('SELECT id FROM users WHERE LOWER(email) = $1', [normalizedEmail]);
    if (found.rows.length === 0) {
      return res.status(404).json({ error: 'No account found with this email.' });
    }
    const code = String(Math.floor(100000 + Math.random() * 900000));
    const codeHash = hashPassword(code);
    const expiresAt = new Date(Date.now() + 20 * 60 * 1000).toISOString();

    await pool.query(
      'UPDATE users SET reset_code_hash = $1, reset_code_expires = $2 WHERE id = $3',
      [codeHash, expiresAt, found.rows[0].id]
    );

    res.json({
      message: 'Reset code generated (valid for 20 minutes). Enter it below to set your new password.',
      reset_code: code
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/auth/reset-password', async (req, res) => {
  const { email, code, new_password } = req.body;
  if (!email || !code || !new_password || String(new_password).length < 4) {
    return res.status(400).json({ error: 'Provide email, reset code, and a new password (at least 4 characters).' });
  }

  const normalizedEmail = email.trim().toLowerCase();
  try {
    const userRes = await pool.query('SELECT * FROM users WHERE LOWER(email) = $1', [normalizedEmail]);
    if (userRes.rows.length === 0) {
      return res.status(404).json({ error: 'Account not found.' });
    }
    const u = userRes.rows[0];
    const notExpired = u.reset_code_expires && new Date(u.reset_code_expires).getTime() > Date.now();
    if (!u.reset_code_hash || !notExpired || u.reset_code_hash !== hashPassword(String(code).trim())) {
      return res.status(400).json({ error: 'Invalid or expired reset code.' });
    }

    await pool.query(
      `UPDATE users
       SET password_hash = $1, reset_code_hash = '', reset_code_expires = NULL
       WHERE id = $2`,
      [hashPassword(new_password), u.id]
    );

    res.json({ message: 'Password updated successfully. You can now login with your new password.' });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.get('/api/me', requireAuth, async (req, res) => {
  try {
    const userRes = await pool.query('SELECT * FROM users WHERE id = $1', [req.userId]);
    if (userRes.rows.length === 0) {
      return res.status(404).json({ error: 'User not found.' });
    }
    const user = { ...userRes.rows[0] };
    delete user.password_hash;
    delete user.reset_code_hash;
    user.has_active_sub = isSubscriptionActive(user);

    const countRes = await pool.query('SELECT COUNT(*) AS count FROM documents WHERE user_id = $1', [req.userId]);
    const docsUsed = parseInt(countRes.rows[0].count, 10);

    res.json({
      user,
      docs_used: docsUsed,
      free_limit: FREE_DOC_LIMIT
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.put('/api/profile/style', requireAuth, async (req, res) => {
  const { full_name, font_family, font_size, text_color, biz_name, biz_contact, biz_address, logo_url, currency } = req.body;
  try {
    await pool.query(
      `UPDATE users
       SET full_name = COALESCE($1, full_name),
           font_family = COALESCE($2, font_family),
           font_size = COALESCE($3, font_size),
           text_color = COALESCE($4, text_color),
           biz_name = COALESCE($5, biz_name),
           biz_contact = COALESCE($6, biz_contact),
           biz_address = COALESCE($7, biz_address),
           logo_url = COALESCE($8, logo_url),
           currency = COALESCE($9, currency)
       WHERE id = $10`,
      [
        full_name !== undefined && String(full_name).trim() ? String(full_name).trim() : null,
        font_family || null,
        font_size || null,
        text_color || null,
        biz_name !== undefined && String(biz_name).trim() ? String(biz_name).trim() : null,
        biz_contact !== undefined ? String(biz_contact).trim() : null,
        biz_address !== undefined ? String(biz_address).trim() : null,
        logo_url !== undefined ? logo_url : null,
        currency || null,
        req.userId
      ]
    );
    const updated = await pool.query('SELECT * FROM users WHERE id = $1', [req.userId]);
    const user = { ...updated.rows[0] };
    delete user.password_hash;
    delete user.reset_code_hash;
    user.has_active_sub = isSubscriptionActive(user);
    res.json({ message: 'Style & business settings saved.', user });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/billing/verify', requireAuth, async (req, res) => {
  const { transaction_id, tx_ref, plan_type, billing_mode } = req.body;
  try {
    const txData = await verifyFlutterwaveTransaction(transaction_id);
    const planKey = PLANS[plan_type]
      ? plan_type
      : (txData.meta && PLANS[txData.meta.plan_type] ? txData.meta.plan_type : 'monthly');
    const expectedPlan = PLANS[planKey];
    const mode = billing_mode || (txData.meta && txData.meta.billing_mode) || 'auto';

    if (
      txData.status !== 'successful' ||
      Number(txData.amount) < expectedPlan.amount ||
      String(txData.currency || '').toUpperCase() !== expectedPlan.currency
    ) {
      return res.status(400).json({ error: 'Payment amount or status did not match the selected plan.' });
    }

    const updatedUser = await activateUserPlan(
      req.userId,
      planKey,
      txData.tx_ref || tx_ref || `FLW-${transaction_id}`,
      transaction_id,
      txData.amount,
      txData.currency,
      mode
    );

    if (updatedUser) {
      updatedUser.has_active_sub = isSubscriptionActive(updatedUser);
    }

    res.json({
      message: `${expectedPlan.label} activated successfully.`,
      user: updatedUser
    });
  } catch (err) {
    res.status(400).json({ error: err.message || 'Verification failed.' });
  }
});

app.post('/api/webhooks/flutterwave', async (req, res) => {
  try {
    const expectedHash = process.env.FLW_WEBHOOK_HASH;
    const receivedHash = req.headers['verif-hash'];

    if (expectedHash && receivedHash !== expectedHash) {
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

      const expectedPlan = PLANS[planKey];
      const validAmount =
        Number(verified.amount) >= expectedPlan.amount &&
        String(verified.currency || '').toUpperCase() === expectedPlan.currency;

      if (userId && validAmount) {
        await activateUserPlan(
          userId,
          planKey,
          verified.tx_ref || payload.tx_ref || `WH-${payload.id}`,
          payload.id,
          verified.amount,
          verified.currency,
          meta.billing_mode || 'auto'
        );
      }
    }

    return res.status(200).json({ received: true });
  } catch (err) {
    console.error('Webhook error:', err.message);
    return res.status(200).json({ received: true, note: err.message });
  }
});

app.post('/api/documents', requireAuth, async (req, res) => {
  const { doc_number, doc_type, cust_name, cust_contact, doc_date, items, grand_total, signature_data, notes } = req.body;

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
      doc_number,
      doc_type,
      user.currency || '$',
      user.full_name || '',
      user.biz_name,
      user.biz_contact || '',
      user.biz_address || '',
      user.logo_url || '',
      (cust_name || '').trim(),
      (cust_contact || '').trim(),
      doc_date || new Date().toISOString().split('T')[0],
      JSON.stringify(items),
      parseFloat(grand_total) || 0,
      signature_data || '',
      (notes || '').trim()
    ];

    const result = await pool.query(sql, params);
    res.status(201).json({
      message: 'Saved to History.',
      document: result.rows[0],
      docs_used: docsUsed + 1,
      free_limit: FREE_DOC_LIMIT
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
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
    res.status(500).json({ error: err.message });
  }
});

app.delete('/api/documents/:id', requireAuth, async (req, res) => {
  try {
    const docId = parseInt(req.params.id, 10);
    if (!Number.isInteger(docId)) {
      return res.status(400).json({ error: 'Invalid document ID.' });
    }
    const deleted = await pool.query(
      'DELETE FROM documents WHERE id = $1 AND user_id = $2 RETURNING id',
      [docId, req.userId]
    );
    if (deleted.rows.length === 0) {
      return res.status(404).json({ error: 'Document not found.' });
    }
    res.json({ message: 'Document deleted.', id: docId });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.use(express.static(__dirname, { maxAge: '1h' }));

app.use((req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

initDatabase().then(() => {
  app.listen(PORT, () => {
    console.log(`QuickReceipt Server running on port ${PORT}`);
  });
});

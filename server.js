const express = require('express');
const { Pool } = require('pg');
const cors = require('cors');
const crypto = require('crypto');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;
const FREE_DOC_LIMIT = 5; // Number of free receipts/invoices before payment is required

app.use(cors());
app.use(express.json());
app.use(express.static(__dirname));

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false
});

function hashPassword(password) {
  return crypto.createHash('sha256').update(password).digest('hex');
}

function createToken(userId) {
  const payload = Buffer.from(JSON.stringify({ userId, exp: Date.now() + 7 * 24 * 60 * 60 * 1000 })).toString('base64url');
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
    return res.status(401).json({ error: 'Please sign in first.' });
  }
  req.userId = userId;
  next();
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
        currency TEXT DEFAULT '₦',
        is_paid INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS documents (
        id SERIAL PRIMARY KEY,
        user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
        doc_number TEXT NOT NULL,
        doc_type TEXT NOT NULL,
        currency TEXT NOT NULL,
        biz_name TEXT NOT NULL,
        biz_contact TEXT DEFAULT '',
        biz_address TEXT DEFAULT '',
        cust_name TEXT DEFAULT 'Customer',
        cust_contact TEXT DEFAULT '',
        doc_date TEXT NOT NULL,
        items_json TEXT NOT NULL,
        grand_total REAL NOT NULL,
        notes TEXT DEFAULT '',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

    // Ensure user_id column exists if upgrading an older table
    await pool.query(`ALTER TABLE documents ADD COLUMN IF NOT EXISTS user_id INTEGER`);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS ads (
        id SERIAL PRIMARY KEY,
        sponsor_name TEXT NOT NULL,
        headline TEXT NOT NULL,
        target_url TEXT NOT NULL,
        country_target TEXT DEFAULT 'GLOBAL',
        active INTEGER DEFAULT 1,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

    const adCountResult = await pool.query('SELECT COUNT(*) AS count FROM ads');
    if (parseInt(adCountResult.rows[0].count, 10) === 0) {
      await pool.query(
        `INSERT INTO ads (sponsor_name, headline, target_url, country_target, active) VALUES ($1, $2, $3, $4, 1)`,
        [
          'QuickReceipt Ads',
          'Promote your business to traders & freelancers in every country worldwide!',
          '#advertise',
          'GLOBAL'
        ]
      );
    }

    console.log('PostgreSQL tables ready.');
  } catch (err) {
    console.error('Database initialization error:', err.message);
  }
}

// Register new user with full business details
app.post('/api/auth/register', async (req, res) => {
  const { full_name, email, password, biz_name, biz_contact, biz_address, currency } = req.body;
  if (!full_name || !email || !password || !biz_name) {
    return res.status(400).json({ error: 'Please fill in your name, email, password, and business name.' });
  }

  const normalizedEmail = email.trim().toLowerCase();
  try {
    const existing = await pool.query('SELECT id FROM users WHERE email = $1', [normalizedEmail]);
    if (existing.rows.length > 0) {
      return res.status(409).json({ error: 'An account with this email already exists. Please sign in.' });
    }

    const result = await pool.query(
      `INSERT INTO users (full_name, email, password_hash, biz_name, biz_contact, biz_address, currency, is_paid)
       VALUES ($1, $2, $3, $4, $5, $6, $7, 0)
       RETURNING id, full_name, email, biz_name, biz_contact, biz_address, currency, is_paid`,
      [
        full_name.trim(),
        normalizedEmail,
        hashPassword(password),
        biz_name.trim(),
        (biz_contact || '').trim(),
        (biz_address || '').trim(),
        currency || '₦'
      ]
    );

    const user = result.rows[0];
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

// Sign in user
app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) {
    return res.status(400).json({ error: 'Email and password are required.' });
  }

  const normalizedEmail = email.trim().toLowerCase();
  try {
    const result = await pool.query(
      `SELECT id, full_name, email, password_hash, biz_name, biz_contact, biz_address, currency, is_paid
       FROM users WHERE email = $1`,
      [normalizedEmail]
    );

    if (result.rows.length === 0 || result.rows[0].password_hash !== hashPassword(password)) {
      return res.status(401).json({ error: 'Invalid email or password.' });
    }

    const user = result.rows[0];
    delete user.password_hash;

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

// Get current logged-in user profile and usage quota
app.get('/api/me', requireAuth, async (req, res) => {
  try {
    const userRes = await pool.query(
      `SELECT id, full_name, email, biz_name, biz_contact, biz_address, currency, is_paid
       FROM users WHERE id = $1`,
      [req.userId]
    );
    if (userRes.rows.length === 0) {
      return res.status(404).json({ error: 'User not found.' });
    }
    const countRes = await pool.query('SELECT COUNT(*) AS count FROM documents WHERE user_id = $1', [req.userId]);
    const docsUsed = parseInt(countRes.rows[0].count, 10);

    res.json({
      user: userRes.rows[0],
      docs_used: docsUsed,
      free_limit: FREE_DOC_LIMIT
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Unlock paid plan once free limit is reached
app.post('/api/billing/activate', requireAuth, async (req, res) => {
  try {
    await pool.query('UPDATE users SET is_paid = 1 WHERE id = $1', [req.userId]);
    res.json({ message: 'Payment confirmed! Unlimited receipts & invoices are now active.', is_paid: 1 });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Save a new Receipt or Invoice (enforces free limit unless paid)
app.post('/api/documents', requireAuth, async (req, res) => {
  const { doc_number, doc_type, cust_name, cust_contact, doc_date, items, grand_total, notes } = req.body;

  if (!doc_number || !doc_type || !Array.isArray(items) || items.length === 0) {
    return res.status(400).json({ error: 'Please enter document details and at least one item.' });
  }

  try {
    const userRes = await pool.query(
      'SELECT biz_name, biz_contact, biz_address, currency, is_paid FROM users WHERE id = $1',
      [req.userId]
    );
    if (userRes.rows.length === 0) {
      return res.status(404).json({ error: 'User account not found.' });
    }
    const user = userRes.rows[0];

    const countRes = await pool.query('SELECT COUNT(*) AS count FROM documents WHERE user_id = $1', [req.userId]);
    const docsUsed = parseInt(countRes.rows[0].count, 10);

    if (user.is_paid !== 1 && docsUsed >= FREE_DOC_LIMIT) {
      return res.status(402).json({
        error: `You have used all ${FREE_DOC_LIMIT} free receipts/invoices. Please complete payment to continue.`,
        payment_required: true,
        docs_used: docsUsed,
        free_limit: FREE_DOC_LIMIT
      });
    }

    const sql = `
      INSERT INTO documents (
        user_id, doc_number, doc_type, currency, biz_name, biz_contact, biz_address,
        cust_name, cust_contact, doc_date, items_json, grand_total, notes
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
      RETURNING id, doc_number, doc_date, grand_total
    `;

    const params = [
      req.userId,
      doc_number,
      doc_type,
      user.currency || '₦',
      user.biz_name,
      user.biz_contact || '',
      user.biz_address || '',
      (cust_name || '').trim() || 'Customer',
      (cust_contact || '').trim(),
      doc_date || new Date().toISOString().split('T')[0],
      JSON.stringify(items),
      parseFloat(grand_total) || 0,
      (notes || '').trim()
    ];

    const result = await pool.query(sql, params);
    res.status(201).json({
      message: 'Saved to History!',
      document: result.rows[0],
      docs_used: docsUsed + 1,
      free_limit: FREE_DOC_LIMIT
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Fetch logged-in user's saved Receipts/Invoices History
app.get('/api/documents', requireAuth, async (req, res) => {
  try {
    const result = await pool.query(
      'SELECT * FROM documents WHERE user_id = $1 ORDER BY id DESC LIMIT 100',
      [req.userId]
    );
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Fetch active Global Ad
app.get('/api/ads/active', async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM ads WHERE active = 1 ORDER BY RANDOM() LIMIT 1');
    res.json(result.rows[0] || null);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Submit an Advertiser Campaign
app.post('/api/ads', async (req, res) => {
  const { sponsor_name, headline, target_url, country_target } = req.body;
  if (!sponsor_name || !headline || !target_url) {
    return res.status(400).json({ error: 'All advertisement fields are required.' });
  }

  try {
    const result = await pool.query(
      `INSERT INTO ads (sponsor_name, headline, target_url, country_target, active) VALUES ($1, $2, $3, $4, 0) RETURNING id`,
      [sponsor_name, headline, target_url, country_target || 'GLOBAL']
    );
    res.status(201).json({
      message: 'Ad request submitted! Admin will review and activate it.',
      ad_id: result.rows[0].id
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

initDatabase().then(() => {
  app.listen(PORT, () => {
    console.log(`QuickReceipt Global Server running on port ${PORT}`);
  });
});

const express = require('express');
const { Pool } = require('pg');
const cors = require('cors');
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// PostgreSQL Connection Pool (Works locally if DATABASE_URL is set, and on Render 24/7)
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL ? { rejectUnauthorized: false } : false
});

// Initialize Database Tables
async function initDatabase() {
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS documents (
        id SERIAL PRIMARY KEY,
        doc_number TEXT NOT NULL,
        doc_type TEXT NOT NULL,
        currency TEXT NOT NULL,
        biz_name TEXT NOT NULL,
        biz_contact TEXT,
        biz_address TEXT,
        cust_name TEXT NOT NULL,
        cust_contact TEXT,
        doc_date TEXT NOT NULL,
        items_json TEXT NOT NULL,
        discount REAL DEFAULT 0,
        tax_rate REAL DEFAULT 0,
        grand_total REAL NOT NULL,
        notes TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
      )
    `);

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
    const count = parseInt(adCountResult.rows[0].count, 10);

    if (count === 0) {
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

// API Route: Save a new Receipt or Invoice
app.post('/api/documents', async (req, res) => {
  const {
    doc_number,
    doc_type,
    currency,
    biz_name,
    biz_contact,
    biz_address,
    cust_name,
    cust_contact,
    doc_date,
    items,
    discount,
    tax_rate,
    grand_total,
    notes
  } = req.body;

  if (!doc_number || !biz_name || !items) {
    return res.status(400).json({ error: 'Missing required receipt fields.' });
  }

  const sql = `
    INSERT INTO documents (
      doc_number, doc_type, currency, biz_name, biz_contact, biz_address,
      cust_name, cust_contact, doc_date, items_json, discount, tax_rate, grand_total, notes
    ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)
    RETURNING id
  `;

  const params = [
    doc_number,
    doc_type,
    currency,
    biz_name,
    biz_contact || '',
    biz_address || '',
    cust_name || 'Walk-in Customer',
    cust_contact || '',
    doc_date,
    JSON.stringify(items),
    discount || 0,
    tax_rate || 0,
    grand_total,
    notes || ''
  ];

  try {
    const result = await pool.query(sql, params);
    res.status(201).json({
      message: 'Document saved successfully to database.',
      id: result.rows[0].id
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// API Route: Fetch saved Receipts/Invoices
app.get('/api/documents', async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM documents ORDER BY created_at DESC LIMIT 50');
    res.json(result.rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// API Route: Fetch active Global Ad
app.get('/api/ads/active', async (req, res) => {
  try {
    const result = await pool.query('SELECT * FROM ads WHERE active = 1 ORDER BY RANDOM() LIMIT 1');
    res.json(result.rows[0] || null);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// API Route: Submit an Advertiser Campaign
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

// Start Server after initializing Database
initDatabase().then(() => {
  app.listen(PORT, () => {
    console.log(`QuickReceipt Global Server running on port ${PORT}`);
  });
});

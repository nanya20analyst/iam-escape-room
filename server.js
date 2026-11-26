/**
 * IAM ESCAPE ROOM - web server
 * ----------------------------
 * Start it with:   npm start
 * Then open:       http://localhost:3000
 *
 * This one server does two jobs:
 *   1. serves the website files from the ../frontend folder
 *   2. answers the REST API requests under /api/...
 */
require('dotenv').config();

const crypto = require('crypto');
const path = require('path');
const express = require('express');
const helmet = require('helmet');
const session = require('express-session');
const MySQLStore = require('express-mysql-session')(session);

const { pool, query } = require('./config/db');
const { guardPages } = require('./middleware/auth');
const { apiNotFound, errorHandler } = require('./middleware/errorHandler');
const apiRoutes = require('./routes');

const PORT = parseInt(process.env.PORT || '3000', 10);
const IS_PRODUCTION = process.env.NODE_ENV === 'production';

// ---------- session secret ----------
let sessionSecret = process.env.SESSION_SECRET;
if (!sessionSecret || sessionSecret.startsWith('change-this')) {
  if (IS_PRODUCTION) {
    console.error('SESSION_SECRET is missing in .env - refusing to start in production.');
    process.exit(1);
  }
  sessionSecret = crypto.randomBytes(32).toString('hex');
  console.warn('WARNING: SESSION_SECRET is not set in .env. A temporary one is used, so everyone is logged out when the server restarts.');
}

const app = express();
app.disable('x-powered-by');

// ---------- security headers ----------
app.use(
  helmet({
    contentSecurityPolicy: {
      directives: {
        defaultSrc: ["'self'"],
        scriptSrc: ["'self'"],
        styleSrc: ["'self'", "'unsafe-inline'"],
        imgSrc: ["'self'", 'data:'],
        connectSrc: ["'self'"],
        fontSrc: ["'self'"],
        objectSrc: ["'none'"],
        baseUri: ["'self'"],
        formAction: ["'self'"],
        frameAncestors: ["'none'"],
        upgradeInsecureRequests: null, // we run on plain http://localhost
      },
    },
  })
);

app.use(express.json({ limit: '100kb' }));

// ---------- sessions (stored in MySQL, so logins survive a server restart) ----------
const sessionStore = new MySQLStore({ clearExpired: true, checkExpirationInterval: 15 * 60 * 1000, expiration: 8 * 60 * 60 * 1000 }, pool);

app.use(
  session({
    name: 'iamroom.sid',
    secret: sessionSecret,
    store: sessionStore,
    resave: false,
    saveUninitialized: false, // no cookie for visitors who never log in
    cookie: {
      httpOnly: true, // JavaScript in the page cannot read the cookie
      sameSite: 'lax', // blocks the cookie on cross-site POST requests (CSRF protection)
      secure: process.env.COOKIE_SECURE === 'true', // set to true only when using HTTPS
      maxAge: 8 * 60 * 60 * 1000, // 8 hours
    },
  })
);

// ---------- API ----------
app.get('/api/health', async (req, res) => {
  try {
    await query('SELECT 1');
    res.json({ status: 'ok', database: 'connected' });
  } catch (err) {
    console.error('Health check failed:', err.message);
    res.status(503).json({ status: 'error', database: 'not connected' });
  }
});
app.use('/api', apiRoutes);
app.use('/api', apiNotFound);

// ---------- website files ----------
const FRONTEND_DIR = path.join(__dirname, '..', 'frontend');
app.use(guardPages); // dashboard + rooms pages need a login
app.use(express.static(FRONTEND_DIR, { dotfiles: 'ignore', index: 'index.html' }));

// ---------- errors ----------
app.use(errorHandler);

// ---------- start ----------
async function start() {
  try {
    await query('SELECT 1');
    console.log('MySQL connection OK.');
  } catch (err) {
    console.error('\nCould NOT connect to MySQL: ' + err.message);
    console.error('Check DB_HOST / DB_USER / DB_PASSWORD / DB_NAME in backend/.env and make sure MySQL is running.\n');
    process.exit(1);
  }

  const rooms = await query('SELECT COUNT(*) AS n FROM rooms');
  if (rooms[0].n === 0) {
    console.warn('WARNING: the rooms table is empty. Run database/sample_data.sql (or "npm run setup-db").');
  }

  app.listen(PORT, () => {
    console.log(`\nIAM ESCAPE ROOM is running:  http://localhost:${PORT}\n`);
  });
}

if (require.main === module) start();

module.exports = app;

const express = require('express');
const fs = require('fs');
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const cors = require('cors');
const { v4: uuidv4 } = require('uuid');

const DATA_FILE = path.join(__dirname, 'data.json');
const JWT_SECRET = process.env.JWT_SECRET || 'change_this_secret';

const app = express();
app.use(cors());
app.use(express.json());

function readData() {
  if (!fs.existsSync(DATA_FILE)) {
    fs.writeFileSync(DATA_FILE, JSON.stringify({ users: [], customers: [] }, null, 2));
  }
  return JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
}

function writeData(data) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2));
}

// Middleware: authenticate token
function authMiddleware(req, res, next) {
  const authHeader = req.headers.authorization;
  if (!authHeader) return res.status(401).json({ error: 'Missing Authorization header' });
  const parts = authHeader.split(' ');
  if (parts.length !== 2) return res.status(401).json({ error: 'Invalid Authorization header' });
  const token = parts[1];
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

// Middleware: require admin role
function requireAdmin(req, res, next) {
  if (!req.user || req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
  next();
}

// Register
app.post('/api/register', async (req, res) => {
  const { name, email, password } = req.body;
  let { role } = req.body;
  console.log('[REGISTER] body:', req.body);
  // Default role to 'staff' if not provided
  if (!role) role = 'staff';

  if (!name || !email || !password) {
    console.warn('[REGISTER] missing fields', { name, email, password, role });
    return res.status(400).json({ error: 'Missing fields: name, email, password are required' });
  }

  const data = readData();
  if (data.users.find(u => u.email === email)) {
    console.warn('[REGISTER] email exists:', email);
    return res.status(400).json({ error: 'Email exists' });
  }

  try {
    const hashed = await bcrypt.hash(password, 10);
    const user = { id: uuidv4(), name, email, password: hashed, role };
    data.users.push(user);
    writeData(data);
    console.log('[REGISTER] success:', email, 'role=', role);
    res.json({ message: 'Registered' });
  } catch (err) {
    console.error('[REGISTER] error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Login
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Missing fields' });

  const data = readData();
  const user = data.users.find(u => u.email === email);
  if (!user) return res.status(400).json({ error: 'Invalid credentials' });

  const ok = await bcrypt.compare(password, user.password);
  if (!ok) return res.status(400).json({ error: 'Invalid credentials' });

  const token = jwt.sign({ id: user.id, email: user.email, name: user.name, role: user.role }, JWT_SECRET, { expiresIn: '8h' });
  res.json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
});

// Admin: Create user with custom starting points
app.post('/api/admin/create-user-with-points', authMiddleware, requireAdmin, async (req, res) => {
  const { name, email, password, points } = req.body;
  console.log('[CREATE_USER] body:', req.body);
  if (!name || !email || !password) return res.status(400).json({ error: 'Missing fields: name, email, password required' });

  const data = readData();
  const pointsVal = Math.max(0, Number(points) || 100);
  
  if (data.users.find(u => u.email === email)) {
    console.warn('[CREATE_USER] email exists:', email);
    return res.status(400).json({ error: 'Email exists' });
  }

  try {
    const hashed = await bcrypt.hash(password, 10);
    const user = { id: uuidv4(), name, email, password: hashed, role: 'staff', initialPoints: pointsVal };
    data.users.push(user);
    writeData(data);
    console.log('[CREATE_USER] success:', email, 'initialPoints=', pointsVal);
    res.json({ message: 'User created', initialPoints: pointsVal });
  } catch (err) {
    console.error('[CREATE_USER] error:', err);
    res.status(500).json({ error: 'Internal server error' });
  }
});

// Get current user
app.get('/api/me', authMiddleware, (req, res) => {
  res.json({ user: req.user });
});

// Customers (admin only)
app.get('/api/customers', authMiddleware, requireAdmin, (req, res) => {
  const data = readData();
  res.json({ customers: data.customers });
});

app.post('/api/customers', authMiddleware, requireAdmin, (req, res) => {
  const { name, email, phone, address, orders } = req.body;
  if (!name || !email) return res.status(400).json({ error: 'Missing fields' });
  const data = readData();
  const customer = { id: uuidv4(), name, email, phone: phone || '', address: address || '', orders: orders || 0 };
  data.customers.push(customer);
  writeData(data);
  res.json({ customer });
});

// Simple health
app.get('/api/health', (req, res) => res.json({ ok: true }));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Server running on http://localhost:${PORT}`));

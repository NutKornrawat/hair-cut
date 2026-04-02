const express = require('express');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const cookieParser = require('cookie-parser');
const path = require('path');
const db = require('./database');

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// --- Auth Middleware ---
function getSessionUser(req) {
  const sid = req.cookies?.sid;
  if (!sid) return null;
  const session = db.prepare('SELECT * FROM sessions WHERE id = ?').get(sid);
  if (!session) return null;
  return db.prepare('SELECT id, username, name, role FROM employees WHERE id = ?').get(session.employee_id);
}

function requireAuth(req, res, next) {
  const user = getSessionUser(req);
  if (!user) {
    if (req.xhr || req.headers.accept?.includes('json')) {
      return res.status(401).json({ error: 'กรุณาเข้าสู่ระบบ' });
    }
    return res.redirect('/');
  }
  req.user = user;
  next();
}

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'ต้องเป็น Admin เท่านั้น' });
  }
  next();
}

// --- Auth Routes ---
app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  const user = db.prepare('SELECT * FROM employees WHERE username = ? AND active = 1').get(username);
  if (!user || !bcrypt.compareSync(password, user.password)) {
    return res.status(401).json({ error: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
  }
  const sessionId = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions (id, employee_id) VALUES (?, ?)').run(sessionId, user.id);
  res.cookie('sid', sessionId, { httpOnly: true, maxAge: 86400000 }); // 24 hours
  res.json({ success: true, user: { id: user.id, name: user.name, role: user.role } });
});

app.post('/api/logout', (req, res) => {
  const sid = req.cookies?.sid;
  if (sid) {
    db.prepare('DELETE FROM sessions WHERE id = ?').run(sid);
    res.clearCookie('sid');
  }
  res.json({ success: true });
});

app.get('/api/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

// --- Employee Routes (Admin) ---
app.get('/api/employees', requireAuth, (req, res) => {
  const employees = db.prepare('SELECT id, username, name, role, active, created_at FROM employees ORDER BY id').all();
  res.json(employees);
});

app.post('/api/employees', requireAuth, requireAdmin, (req, res) => {
  const { username, password, name, role } = req.body;
  if (!username || !password || !name) {
    return res.status(400).json({ error: 'กรุณากรอกข้อมูลให้ครบ' });
  }
  const hashed = bcrypt.hashSync(password, 10);
  try {
    const result = db.prepare('INSERT INTO employees (username, password, name, role) VALUES (?, ?, ?, ?)')
      .run(username, hashed, name, role || 'staff');
    res.json({ success: true, id: result.lastInsertRowid });
  } catch (e) {
    if (e.message.includes('UNIQUE')) {
      return res.status(400).json({ error: 'ชื่อผู้ใช้นี้มีอยู่แล้ว' });
    }
    throw e;
  }
});

app.put('/api/employees/:id', requireAuth, requireAdmin, (req, res) => {
  const { name, role, active, password } = req.body;
  if (password) {
    const hashed = bcrypt.hashSync(password, 10);
    db.prepare('UPDATE employees SET name=?, role=?, active=?, password=? WHERE id=?')
      .run(name, role, active ? 1 : 0, hashed, req.params.id);
  } else {
    db.prepare('UPDATE employees SET name=?, role=?, active=? WHERE id=?')
      .run(name, role, active ? 1 : 0, req.params.id);
  }
  res.json({ success: true });
});

app.delete('/api/employees/:id', requireAuth, requireAdmin, (req, res) => {
  db.prepare('DELETE FROM sessions WHERE employee_id = ?').run(req.params.id);
  db.prepare('DELETE FROM employees WHERE id = ?').run(req.params.id);
  res.json({ success: true });
});

// --- Services Routes ---
app.get('/api/services', requireAuth, (req, res) => {
  const services = db.prepare('SELECT * FROM services ORDER BY category, name').all();
  res.json(services);
});

app.post('/api/services', requireAuth, requireAdmin, (req, res) => {
  const { name, price, category } = req.body;
  if (!name || !price) return res.status(400).json({ error: 'กรุณากรอกข้อมูลให้ครบ' });
  const result = db.prepare('INSERT INTO services (name, price, category) VALUES (?, ?, ?)').run(name, price, category || 'อื่นๆ');
  res.json({ success: true, id: result.lastInsertRowid });
});

app.put('/api/services/:id', requireAuth, requireAdmin, (req, res) => {
  const { name, price, category } = req.body;
  db.prepare('UPDATE services SET name=?, price=?, category=? WHERE id=?').run(name, price, category, req.params.id);
  res.json({ success: true });
});

app.delete('/api/services/:id', requireAuth, requireAdmin, (req, res) => {
  db.prepare('DELETE FROM services WHERE id = ?').run(req.params.id);
  res.json({ success: true });
});

// --- Work Records ---
app.post('/api/work-records', requireAuth, (req, res) => {
  const { service_id, customer_name, price, note, employee_id, services } = req.body;
  const empId = parseInt(employee_id) || req.user.id;

  // Only admin can record for other employees
  if (empId !== req.user.id && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'ไม่มีสิทธิ์บันทึกให้พนักงานคนอื่น' });
  }

  // Support multiple services in one request
  const items = services || [{ service_id, price }];

  if (!items.length) return res.status(400).json({ error: 'กรุณาเลือกบริการอย่างน้อย 1 รายการ' });

  const visitId = crypto.randomBytes(8).toString('hex');
  const insert = db.prepare('INSERT INTO work_records (visit_id, employee_id, service_id, customer_name, price, note) VALUES (?, ?, ?, ?, ?, ?)');
  const insertMany = db.transaction((rows) => {
    const ids = [];
    for (const row of rows) {
      if (!row.service_id || !row.price) continue;
      const result = insert.run(visitId, empId, row.service_id, customer_name || 'ลูกค้า', row.price, note || '');
      ids.push(result.lastInsertRowid);
    }
    return ids;
  });

  const ids = insertMany(items);
  res.json({ success: true, ids });
});

app.get('/api/work-records', requireAuth, (req, res) => {
  const { date_from, date_to, employee_id } = req.query;
  let query = `
    SELECT wr.*, e.name as employee_name, s.name as service_name, s.category
    FROM work_records wr
    JOIN employees e ON wr.employee_id = e.id
    JOIN services s ON wr.service_id = s.id
    WHERE 1=1
  `;
  const params = [];

  if (date_from) {
    query += ' AND date(wr.created_at) >= ?';
    params.push(date_from);
  }
  if (date_to) {
    query += ' AND date(wr.created_at) <= ?';
    params.push(date_to);
  }
  if (employee_id) {
    query += ' AND wr.employee_id = ?';
    params.push(employee_id);
  }
  query += ' ORDER BY wr.created_at DESC';

  const records = db.prepare(query).all(...params);
  res.json(records);
});

app.put('/api/work-records/:id', requireAuth, requireAdmin, (req, res) => {
  const { employee_id, service_id, customer_name, price, note } = req.body;
  db.prepare('UPDATE work_records SET employee_id=?, service_id=?, customer_name=?, price=?, note=? WHERE id=?')
    .run(employee_id, service_id, customer_name || 'ลูกค้า', price, note || '', req.params.id);
  res.json({ success: true });
});

app.delete('/api/work-records/:id', requireAuth, requireAdmin, (req, res) => {
  db.prepare('DELETE FROM work_records WHERE id = ?').run(req.params.id);
  res.json({ success: true });
});

// --- Expenses ---
app.post('/api/expenses', requireAuth, requireAdmin, (req, res) => {
  const { category, description, amount, created_at } = req.body;
  if (!category || !amount) return res.status(400).json({ error: 'กรุณากรอกข้อมูลให้ครบ' });
  const result = db.prepare('INSERT INTO expenses (category, description, amount, created_at) VALUES (?, ?, ?, ?)')
    .run(category, description || '', amount, created_at || null);
  res.json({ success: true, id: result.lastInsertRowid });
});

app.get('/api/expenses', requireAuth, (req, res) => {
  const { date_from, date_to, category } = req.query;
  let query = 'SELECT * FROM expenses WHERE 1=1';
  const params = [];

  if (date_from) {
    query += ' AND date(created_at) >= ?';
    params.push(date_from);
  }
  if (date_to) {
    query += ' AND date(created_at) <= ?';
    params.push(date_to);
  }
  if (category) {
    query += ' AND category = ?';
    params.push(category);
  }
  query += ' ORDER BY created_at DESC';

  const expenses = db.prepare(query).all(...params);
  res.json(expenses);
});

app.put('/api/expenses/:id', requireAuth, requireAdmin, (req, res) => {
  const { category, description, amount } = req.body;
  db.prepare('UPDATE expenses SET category=?, description=?, amount=? WHERE id=?')
    .run(category, description, amount, req.params.id);
  res.json({ success: true });
});

app.delete('/api/expenses/:id', requireAuth, requireAdmin, (req, res) => {
  db.prepare('DELETE FROM expenses WHERE id = ?').run(req.params.id);
  res.json({ success: true });
});

// --- Dashboard Stats ---
app.get('/api/dashboard', requireAuth, (req, res) => {
  const { month, year } = req.query;
  const m = month ? parseInt(month) : new Date().getMonth() + 1;
  const y = year ? parseInt(year) : new Date().getFullYear();
  const datePattern = `${y}-${String(m).padStart(2, '0')}%`;

  // Total customers & income (1 visit_id = 1 customer)
  const stats = db.prepare(`
    SELECT COUNT(DISTINCT visit_id) as total_customers,
           COALESCE(SUM(price), 0) as total_income
    FROM work_records WHERE created_at LIKE ?
  `).get(datePattern);

  // By category
  const byCategory = db.prepare(`
    SELECT s.category, COUNT(*) as count, COALESCE(SUM(wr.price), 0) as total
    FROM work_records wr
    JOIN services s ON wr.service_id = s.id
    WHERE wr.created_at LIKE ?
    GROUP BY s.category
    ORDER BY total DESC
  `).all(datePattern);

  // By employee
  const byEmployee = db.prepare(`
    SELECT e.id, e.name,
           COUNT(*) as total_jobs,
           COALESCE(SUM(wr.price), 0) as total_revenue
    FROM work_records wr
    JOIN employees e ON wr.employee_id = e.id
    WHERE wr.created_at LIKE ?
    GROUP BY e.id, e.name
    ORDER BY total_revenue DESC
  `).all(datePattern);

  // Calculate percentage
  const totalIncome = stats.total_income || 1;
  const byEmployeeWithPercent = byEmployee.map(e => ({
    ...e,
    percentage: ((e.total_revenue / totalIncome) * 100).toFixed(1)
  }));

  // Expenses by category
  const expenses = db.prepare(`
    SELECT category, COALESCE(SUM(amount), 0) as total, COUNT(*) as count
    FROM expenses
    WHERE created_at LIKE ?
    GROUP BY category
    ORDER BY total DESC
  `).all(datePattern);

  const totalExpense = db.prepare(`
    SELECT COALESCE(SUM(amount), 0) as total FROM expenses WHERE created_at LIKE ?
  `).get(datePattern).total;

  // Daily breakdown for the month (customers = distinct visits)
  const daily = db.prepare(`
    SELECT date(created_at) as date,
           COUNT(DISTINCT visit_id) as count,
           COALESCE(SUM(price), 0) as total
    FROM work_records
    WHERE created_at LIKE ?
    GROUP BY date(created_at)
    ORDER BY date
  `).all(datePattern);

  res.json({
    month: m,
    year: y,
    total_customers: stats.total_customers,
    total_income: stats.total_income,
    by_category: byCategory,
    by_employee: byEmployeeWithPercent,
    expenses_by_category: expenses,
    total_expense: totalExpense,
    profit: stats.total_income - totalExpense,
    daily
  });
});

// --- Page Routes ---
app.get('/dashboard', requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'dashboard.html'));
});

app.get('/record', requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'record.html'));
});

app.get('/expenses', requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'expenses.html'));
});

app.get('/manage', requireAuth, (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'manage.html'));
});

app.listen(PORT, () => {
  console.log(`\n✅ Server running at http://localhost:${PORT}`);
  console.log(`   Default login: admin / 1234\n`);
});

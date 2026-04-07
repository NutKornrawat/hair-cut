const express = require('express');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const cookieParser = require('cookie-parser');
const path = require('path');
const { pool, initDB } = require('./database');

const app = express();
const PORT = process.env.PORT || 80;

// Middleware
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// --- Auth Middleware ---
async function getSessionUser(req) {
  const sid = req.cookies?.sid;
  if (!sid) return null;
  const [sessions] = await pool.execute('SELECT * FROM sessions WHERE id = ?', [sid]);
  if (!sessions.length) return null;
  const [users] = await pool.execute('SELECT id, username, name, role FROM employees WHERE id = ?', [sessions[0].employee_id]);
  return users[0] || null;
}

function requireAuth(req, res, next) {
  getSessionUser(req).then(user => {
    if (!user) {
      if (req.xhr || req.headers.accept?.includes('json')) {
        return res.status(401).json({ error: 'กรุณาเข้าสู่ระบบ' });
      }
      return res.redirect('/');
    }
    req.user = user;
    next();
  }).catch(next);
}

function requireAdmin(req, res, next) {
  if (req.user.role !== 'admin') {
    return res.status(403).json({ error: 'ต้องเป็น Admin เท่านั้น' });
  }
  next();
}

// --- Auth Routes ---
app.post('/api/login', async (req, res) => {
  try {
    const { username, password } = req.body;
    const [users] = await pool.execute('SELECT * FROM employees WHERE username = ? AND active = 1', [username]);
    const user = users[0];
    if (!user || !bcrypt.compareSync(password, user.password)) {
      return res.status(401).json({ error: 'ชื่อผู้ใช้หรือรหัสผ่านไม่ถูกต้อง' });
    }
    const sessionId = crypto.randomBytes(32).toString('hex');
    await pool.execute('INSERT INTO sessions (id, employee_id) VALUES (?, ?)', [sessionId, user.id]);
    res.cookie('sid', sessionId, { httpOnly: true, maxAge: 86400000 }); // 24 hours
    res.json({ success: true, user: { id: user.id, name: user.name, role: user.role } });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

app.post('/api/logout', async (req, res) => {
  const sid = req.cookies?.sid;
  if (sid) {
    await pool.execute('DELETE FROM sessions WHERE id = ?', [sid]);
    res.clearCookie('sid');
  }
  res.json({ success: true });
});

app.get('/api/me', requireAuth, (req, res) => {
  res.json({ user: req.user });
});

// --- Employee Routes (Admin) ---
app.get('/api/employees', requireAuth, async (req, res) => {
  const [employees] = await pool.execute('SELECT id, username, name, role, active, created_at FROM employees ORDER BY id');
  res.json(employees);
});

app.post('/api/employees', requireAuth, requireAdmin, async (req, res) => {
  const { username, password, name, role } = req.body;
  if (!username || !password || !name) {
    return res.status(400).json({ error: 'กรุณากรอกข้อมูลให้ครบ' });
  }
  const hashed = bcrypt.hashSync(password, 10);
  try {
    const [result] = await pool.execute('INSERT INTO employees (username, password, name, role) VALUES (?, ?, ?, ?)',
      [username, hashed, name, role || 'staff']);
    res.json({ success: true, id: result.insertId });
  } catch (e) {
    if (e.message.includes('UNIQUE') || e.code === 'ER_DUP_ENTRY') {
      return res.status(400).json({ error: 'ชื่อผู้ใช้นี้มีอยู่แล้ว' });
    }
    throw e;
  }
});

app.put('/api/employees/:id', requireAuth, requireAdmin, async (req, res) => {
  const { name, role, active, password } = req.body;
  if (password) {
    const hashed = bcrypt.hashSync(password, 10);
    await pool.execute('UPDATE employees SET name=?, role=?, active=?, password=? WHERE id=?',
      [name, role, active ? 1 : 0, hashed, req.params.id]);
  } else {
    await pool.execute('UPDATE employees SET name=?, role=?, active=? WHERE id=?',
      [name, role, active ? 1 : 0, req.params.id]);
  }
  res.json({ success: true });
});

app.delete('/api/employees/:id', requireAuth, requireAdmin, async (req, res) => {
  await pool.execute('DELETE FROM sessions WHERE employee_id = ?', [req.params.id]);
  await pool.execute('DELETE FROM employees WHERE id = ?', [req.params.id]);
  res.json({ success: true });
});

// --- Services Routes ---
app.get('/api/services', requireAuth, async (req, res) => {
  const [services] = await pool.execute('SELECT * FROM services ORDER BY category, name');
  res.json(services);
});

app.post('/api/services', requireAuth, requireAdmin, async (req, res) => {
  const { name, price, category } = req.body;
  if (!name || !price) return res.status(400).json({ error: 'กรุณากรอกข้อมูลให้ครบ' });
  const [result] = await pool.execute('INSERT INTO services (name, price, category) VALUES (?, ?, ?)', [name, price, category || 'อื่นๆ']);
  res.json({ success: true, id: result.insertId });
});

app.put('/api/services/:id', requireAuth, requireAdmin, async (req, res) => {
  const { name, price, category } = req.body;
  await pool.execute('UPDATE services SET name=?, price=?, category=? WHERE id=?', [name, price, category, req.params.id]);
  res.json({ success: true });
});

app.delete('/api/services/:id', requireAuth, requireAdmin, async (req, res) => {
  await pool.execute('DELETE FROM services WHERE id = ?', [req.params.id]);
  res.json({ success: true });
});

// --- Work Records ---
app.post('/api/work-records', requireAuth, async (req, res) => {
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
  const conn = await pool.getConnection();
  try {
    await conn.beginTransaction();
    const ids = [];
    for (const row of items) {
      if (!row.service_id || !row.price) continue;
      const [result] = await conn.execute(
        'INSERT INTO work_records (visit_id, employee_id, service_id, customer_name, price, note) VALUES (?, ?, ?, ?, ?, ?)',
        [visitId, empId, row.service_id, customer_name || 'ลูกค้า', row.price, note || '']
      );
      ids.push(result.insertId);
    }
    await conn.commit();
    res.json({ success: true, ids });
  } catch (e) {
    await conn.rollback();
    throw e;
  } finally {
    conn.release();
  }
});

app.get('/api/work-records', requireAuth, async (req, res) => {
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
    query += ' AND DATE(wr.created_at) >= ?';
    params.push(date_from);
  }
  if (date_to) {
    query += ' AND DATE(wr.created_at) <= ?';
    params.push(date_to);
  }
  if (employee_id) {
    query += ' AND wr.employee_id = ?';
    params.push(employee_id);
  }
  query += ' ORDER BY wr.created_at DESC';

  const [records] = await pool.execute(query, params);
  res.json(records);
});

app.put('/api/work-records/:id', requireAuth, requireAdmin, async (req, res) => {
  const { employee_id, service_id, customer_name, price, note } = req.body;
  await pool.execute('UPDATE work_records SET employee_id=?, service_id=?, customer_name=?, price=?, note=? WHERE id=?',
    [employee_id, service_id, customer_name || 'ลูกค้า', price, note || '', req.params.id]);
  res.json({ success: true });
});

app.delete('/api/work-records/:id', requireAuth, requireAdmin, async (req, res) => {
  await pool.execute('DELETE FROM work_records WHERE id = ?', [req.params.id]);
  res.json({ success: true });
});

// --- Expenses ---
app.post('/api/expenses', requireAuth, requireAdmin, async (req, res) => {
  const { category, description, amount, created_at } = req.body;
  if (!category || !amount) return res.status(400).json({ error: 'กรุณากรอกข้อมูลให้ครบ' });
  const [result] = await pool.execute('INSERT INTO expenses (category, description, amount, created_at) VALUES (?, ?, ?, ?)',
    [category, description || '', amount, created_at || null]);
  res.json({ success: true, id: result.insertId });
});

app.get('/api/expenses', requireAuth, async (req, res) => {
  const { date_from, date_to, category } = req.query;
  let query = 'SELECT * FROM expenses WHERE 1=1';
  const params = [];

  if (date_from) {
    query += ' AND DATE(created_at) >= ?';
    params.push(date_from);
  }
  if (date_to) {
    query += ' AND DATE(created_at) <= ?';
    params.push(date_to);
  }
  if (category) {
    query += ' AND category = ?';
    params.push(category);
  }
  query += ' ORDER BY created_at DESC';

  const [expenses] = await pool.execute(query, params);
  res.json(expenses);
});

app.put('/api/expenses/:id', requireAuth, requireAdmin, async (req, res) => {
  const { category, description, amount } = req.body;
  await pool.execute('UPDATE expenses SET category=?, description=?, amount=? WHERE id=?',
    [category, description, amount, req.params.id]);
  res.json({ success: true });
});

app.delete('/api/expenses/:id', requireAuth, requireAdmin, async (req, res) => {
  await pool.execute('DELETE FROM expenses WHERE id = ?', [req.params.id]);
  res.json({ success: true });
});

// --- Dashboard Stats ---
app.get('/api/dashboard', requireAuth, async (req, res) => {
  const { month, year } = req.query;
  const m = month ? parseInt(month) : new Date().getMonth() + 1;
  const y = year ? parseInt(year) : new Date().getFullYear();
  const datePattern = `${y}-${String(m).padStart(2, '0')}%`;

  // Total customers & income (1 visit_id = 1 customer)
  const [statsRows] = await pool.execute(`
    SELECT COUNT(DISTINCT visit_id) as total_customers,
           COALESCE(SUM(price), 0) as total_income
    FROM work_records WHERE created_at LIKE ?
  `, [datePattern]);
  const stats = statsRows[0];

  // By category
  const [byCategory] = await pool.execute(`
    SELECT s.category, COUNT(*) as count, COALESCE(SUM(wr.price), 0) as total
    FROM work_records wr
    JOIN services s ON wr.service_id = s.id
    WHERE wr.created_at LIKE ?
    GROUP BY s.category
    ORDER BY total DESC
  `, [datePattern]);

  // By employee
  const [byEmployee] = await pool.execute(`
    SELECT e.id, e.name,
           COUNT(*) as total_jobs,
           COALESCE(SUM(wr.price), 0) as total_revenue
    FROM work_records wr
    JOIN employees e ON wr.employee_id = e.id
    WHERE wr.created_at LIKE ?
    GROUP BY e.id, e.name
    ORDER BY total_revenue DESC
  `, [datePattern]);

  // Calculate percentage
  const totalIncome = stats.total_income || 1;
  const byEmployeeWithPercent = byEmployee.map(e => ({
    ...e,
    percentage: ((e.total_revenue / totalIncome) * 100).toFixed(1)
  }));

  // Expenses by category
  const [expenses] = await pool.execute(`
    SELECT category, COALESCE(SUM(amount), 0) as total, COUNT(*) as count
    FROM expenses
    WHERE created_at LIKE ?
    GROUP BY category
    ORDER BY total DESC
  `, [datePattern]);

  const [totalExpRows] = await pool.execute(`
    SELECT COALESCE(SUM(amount), 0) as total FROM expenses WHERE created_at LIKE ?
  `, [datePattern]);
  const totalExpense = totalExpRows[0].total;

  // Daily breakdown for the month
  const [daily] = await pool.execute(`
    SELECT DATE(created_at) as date,
           COUNT(DISTINCT visit_id) as count,
           COALESCE(SUM(price), 0) as total
    FROM work_records
    WHERE created_at LIKE ?
    GROUP BY DATE(created_at)
    ORDER BY date
  `, [datePattern]);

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

// Start server
initDB().then(() => {
  app.listen(PORT, () => {
    console.log(`\n Server running at http://localhost:${PORT}`);
    console.log(`   Default login: admin / 1234\n`);
  });
}).catch(err => {
  console.error('Failed to initialize database:', err.message);
  console.error('Make sure MySQL is running in XAMPP');
  process.exit(1);
});

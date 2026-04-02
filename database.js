const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const path = require('path');

const dbPath = process.env.DATABASE_PATH || path.join(__dirname, 'salon.db');
const db = new Database(dbPath);

// Enable WAL mode for better performance
db.pragma('journal_mode = WAL');

// Create tables
db.exec(`
  CREATE TABLE IF NOT EXISTS employees (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    name TEXT NOT NULL,
    role TEXT DEFAULT 'staff',
    active INTEGER DEFAULT 1,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    price REAL NOT NULL,
    category TEXT NOT NULL DEFAULT 'ตัดผม'
  );

  CREATE TABLE IF NOT EXISTS work_records (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    visit_id TEXT NOT NULL,
    employee_id INTEGER NOT NULL,
    service_id INTEGER NOT NULL,
    customer_name TEXT DEFAULT 'ลูกค้า',
    price REAL NOT NULL,
    note TEXT DEFAULT '',
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (employee_id) REFERENCES employees(id),
    FOREIGN KEY (service_id) REFERENCES services(id)
  );

  CREATE TABLE IF NOT EXISTS expenses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    category TEXT NOT NULL,
    description TEXT DEFAULT '',
    amount REAL NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  );

  CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    employee_id INTEGER NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (employee_id) REFERENCES employees(id)
  );
`);

// Seed default data
const userCount = db.prepare('SELECT COUNT(*) as count FROM employees').get();
if (userCount.count === 0) {
  const hashedPassword = bcrypt.hashSync('1234', 10);
  db.prepare('INSERT INTO employees (username, password, name, role) VALUES (?, ?, ?, ?)')
    .run('admin', hashedPassword, 'Admin', 'admin');
  db.prepare('INSERT INTO employees (username, password, name, role) VALUES (?, ?, ?, ?)')
    .run('staff1', bcrypt.hashSync('1234', 10), 'ช่างสมชาย', 'staff');
  db.prepare('INSERT INTO employees (username, password, name, role) VALUES (?, ?, ?, ?)')
    .run('staff2', bcrypt.hashSync('1234', 10), 'ช่างสมหญิง', 'staff');

  // Default services
  const services = [
    { name: 'ตัดผมชาย', price: 200, category: 'ตัดผม' },
    { name: 'ตัดผมหญิง', price: 300, category: 'ตัดผม' },
    { name: 'ตัดผมเด็ก', price: 150, category: 'ตัดผม' },
    { name: 'ดัดผม', price: 800, category: 'ดัด' },
    { name: 'ดัดผมราคาพิเศษ', price: 1200, category: 'ดัด' },
    { name: 'ยืดผม', price: 1000, category: 'ยืด' },
    { name: 'ย้อมสี', price: 500, category: 'ย้อม' },
    { name: 'ทรีตเมนต์ผม', price: 400, category: 'ทรีตเมนต์' },
    { name: 'สปาผม', price: 600, category: 'สปา' },
  ];
  const insertService = db.prepare('INSERT INTO services (name, price, category) VALUES (?, ?, ?)');
  for (const s of services) {
    insertService.run(s.name, s.price, s.category);
  }
}

module.exports = db;

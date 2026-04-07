const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');

const pool = mysql.createPool({
  host: process.env.DB_HOST || 'localhost',
  port: process.env.DB_PORT || 3306,
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || '',
  database: process.env.DB_NAME || 'hair_salon',
  waitForConnections: true,
  connectionLimit: 10,
  charset: 'utf8mb4'
});

async function initDB() {
  // Create database if not exists
  const tempPool = mysql.createPool({
    host: process.env.DB_HOST || 'localhost',
    port: process.env.DB_PORT || 3306,
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    charset: 'utf8mb4'
  });
  await tempPool.execute(`CREATE DATABASE IF NOT EXISTS \`${process.env.DB_NAME || 'hair_salon'}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`);
  await tempPool.end();

  const conn = await pool.getConnection();
  try {
    await conn.execute(`
      CREATE TABLE IF NOT EXISTS employees (
        id INT AUTO_INCREMENT PRIMARY KEY,
        username VARCHAR(255) UNIQUE NOT NULL,
        password VARCHAR(255) NOT NULL,
        name VARCHAR(255) NOT NULL,
        role VARCHAR(50) DEFAULT 'staff',
        active TINYINT DEFAULT 1,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
      )
    `);

    await conn.execute(`
      CREATE TABLE IF NOT EXISTS services (
        id INT AUTO_INCREMENT PRIMARY KEY,
        name VARCHAR(255) NOT NULL,
        price DECIMAL(10,2) NOT NULL,
        category VARCHAR(255) NOT NULL DEFAULT 'ตัดผม'
      )
    `);

    await conn.execute(`
      CREATE TABLE IF NOT EXISTS work_records (
        id INT AUTO_INCREMENT PRIMARY KEY,
        visit_id VARCHAR(255) NOT NULL,
        employee_id INT NOT NULL,
        service_id INT NOT NULL,
        customer_name VARCHAR(255) DEFAULT 'ลูกค้า',
        price DECIMAL(10,2) NOT NULL,
        note TEXT DEFAULT '',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (employee_id) REFERENCES employees(id),
        FOREIGN KEY (service_id) REFERENCES services(id)
      )
    `);

    await conn.execute(`
      CREATE TABLE IF NOT EXISTS expenses (
        id INT AUTO_INCREMENT PRIMARY KEY,
        category VARCHAR(255) NOT NULL,
        description TEXT DEFAULT '',
        amount DECIMAL(10,2) NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
      )
    `);

    await conn.execute(`
      CREATE TABLE IF NOT EXISTS sessions (
        id VARCHAR(255) PRIMARY KEY,
        employee_id INT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (employee_id) REFERENCES employees(id)
      )
    `);

    // Seed default data
    const [rows] = await conn.execute('SELECT COUNT(*) as count FROM employees');
    if (rows[0].count === 0) {
      await conn.execute('INSERT INTO employees (username, password, name, role) VALUES (?, ?, ?, ?)',
        ['admin', bcrypt.hashSync('1234', 10), 'Admin', 'admin']);
      await conn.execute('INSERT INTO employees (username, password, name, role) VALUES (?, ?, ?, ?)',
        ['staff1', bcrypt.hashSync('1234', 10), 'ช่างสมชาย', 'staff']);
      await conn.execute('INSERT INTO employees (username, password, name, role) VALUES (?, ?, ?, ?)',
        ['staff2', bcrypt.hashSync('1234', 10), 'ช่างสมหญิง', 'staff']);

      const services = [
        ['ตัดผมชาย', 200, 'ตัดผม'],
        ['ตัดผมหญิง', 300, 'ตัดผม'],
        ['ตัดผมเด็ก', 150, 'ตัดผม'],
        ['ดัดผม', 800, 'ดัด'],
        ['ดัดผมราคาพิเศษ', 1200, 'ดัด'],
        ['ยืดผม', 1000, 'ยืด'],
        ['ย้อมสี', 500, 'ย้อม'],
        ['ทรีตเมนต์ผม', 400, 'ทรีตเมนต์'],
        ['สปาผม', 600, 'สปา'],
      ];
      for (const [name, price, category] of services) {
        await conn.execute('INSERT INTO services (name, price, category) VALUES (?, ?, ?)', [name, price, category]);
      }
    }
  } finally {
    conn.release();
  }
}

module.exports = { pool, initDB };

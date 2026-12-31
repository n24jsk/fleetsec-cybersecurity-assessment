'use strict';

const initSqlJs = require('sql.js');
const bcrypt = require('bcryptjs');

let dbInstance = null;

async function initDatabase() {
  if (dbInstance) return dbInstance;
  const SQL = await initSqlJs();
  const db = new SQL.Database();

  db.run(`
    CREATE TABLE users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'driver',
      full_name TEXT NOT NULL,
      email TEXT NOT NULL,
      cedula TEXT NOT NULL,
      phone TEXT NOT NULL,
      bank_account TEXT NOT NULL
    );

    CREATE TABLE vehicles (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      plate TEXT UNIQUE NOT NULL,
      driver_id INTEGER NOT NULL,
      lat REAL NOT NULL,
      lng REAL NOT NULL,
      speed_kmh INTEGER NOT NULL,
      status TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE telemetry_events (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      plate TEXT NOT NULL,
      lat REAL NOT NULL,
      lng REAL NOT NULL,
      speed_kmh INTEGER NOT NULL,
      received_at TEXT NOT NULL
    );
  `);

  const driverPass = bcrypt.hashSync('DriverPass#2026!', 10);
  const driver2Pass = bcrypt.hashSync('CarlosPass#2026!', 10);
  const adminPass = bcrypt.hashSync('AdminFleet#2026!', 10);

  const insertUser = db.prepare(`
    INSERT INTO users (username, password_hash, role, full_name, email, cedula, phone, bank_account)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
  `);
  insertUser.run(['driver1', driverPass, 'driver', 'Andres Gomez', 'andres.gomez@fleetsec.co', '1020456789', '+57 3104567890', '4567890123456789']);
  insertUser.run(['driver2', driver2Pass, 'driver', 'Carlos Ramirez', 'carlos.ramirez@fleetsec.co', '1098765432', '+57 3209876543', '9876543210987654']);
  insertUser.run(['admin', adminPass, 'admin', 'Laura Mendoza', 'laura.mendoza@fleetsec.co', '1015223344', '+57 3001122334', '1111222233334444']);
  insertUser.free();

  const insertVehicle = db.prepare(`
    INSERT INTO vehicles (plate, driver_id, lat, lng, speed_kmh, status, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);
  insertVehicle.run(['FSL-101', 1, 4.711, -74.0721, 62, 'ACTIVE', '2026-12-30T20:00:00Z']);
  insertVehicle.run(['FSL-202', 2, 6.2442, -75.5812, 48, 'ACTIVE', '2026-12-30T20:05:00Z']);
  insertVehicle.run(['FSL-303', 3, 3.4516, -76.532, 0, 'PARKED', '2026-12-30T19:50:00Z']);
  insertVehicle.free();

  dbInstance = db;
  return dbInstance;
}

function queryAll(db, sql, params = []) {
  const stmt = db.prepare(sql);
  stmt.bind(params);
  const rows = [];
  while (stmt.step()) {
    rows.push(stmt.getAsObject());
  }
  stmt.free();
  return rows;
}

function queryOne(db, sql, params = []) {
  const rows = queryAll(db, sql, params);
  return rows.length > 0 ? rows[0] : null;
}

function resetDatabase() {
  if (dbInstance) {
    dbInstance.close();
    dbInstance = null;
  }
}

module.exports = { initDatabase, queryAll, queryOne, resetDatabase };

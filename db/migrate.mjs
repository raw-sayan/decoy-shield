import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MIGRATIONS_DIR = path.join(__dirname, 'migrations');
const DEFAULT_DB_PATH = path.resolve(__dirname, '../data/decoy-shield.sqlite');

export const MIGRATION_FILES = [
  '001_demo_app.sql',
  '002_decoy_shield.sql',
];

export function applyMigrations(db) {
  db.exec('PRAGMA foreign_keys = ON;');
  db.exec('PRAGMA journal_mode = WAL;');

  for (const file of MIGRATION_FILES) {
    const fullPath = path.join(MIGRATIONS_DIR, file);
    const sql = fs.readFileSync(fullPath, 'utf8');
    db.exec('BEGIN');
    try {
      db.exec(sql);
      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw new Error(`Migration ${file} failed: ${err.message}`);
    }
  }
}

function isDirectRun() {
  const entry = process.argv[1];
  if (!entry) return false;
  return path.resolve(entry) === fileURLToPath(import.meta.url);
}

if (isDirectRun()) {
  const dbPath = path.resolve(process.env.SQLITE_DB_PATH ?? DEFAULT_DB_PATH);
  fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  const db = new DatabaseSync(dbPath, { enableForeignKeyConstraints: true, timeout: 5000 });
  try {
    applyMigrations(db);
    console.log(`Applied ${MIGRATION_FILES.length} SQLite migrations to ${path.relative(process.cwd(), dbPath) || dbPath}`);
  } finally {
    db.close();
  }
}

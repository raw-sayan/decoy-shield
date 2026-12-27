import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import { buildSeedRows } from './seedData.js';
import { SqliteDemoStore } from './store.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const projectRoot = path.resolve(__dirname, '../../../..');
dotenv.config({ path: path.join(projectRoot, '.env') });

async function seed(): Promise<void> {
  const configuredPath = process.env.SQLITE_DB_PATH ?? './data/decoy-shield.sqlite';
  const dbPath = path.isAbsolute(configuredPath)
    ? configuredPath
    : path.resolve(projectRoot, configuredPath);

  const store = new SqliteDemoStore(dbPath);
  try {
    const rows = buildSeedRows(100);
    for (const row of rows) {
      await store.insertUser(row);
    }
    console.log(`Seeded ${rows.length} synthetic fake users (all @demo.example) into SQLite.`);
  } finally {
    await store.close();
  }
}

seed().catch((err: unknown) => {
  console.error('Seed failed:', err);
  process.exit(1);
});

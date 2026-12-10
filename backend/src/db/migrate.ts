import { loadConfig } from '../config/env.js';
import { applyMigrations, openDatabase } from './database.js';

const config = loadConfig();
const db = openDatabase(config.sqlitePath);
applyMigrations(db);
db.close();
console.log(`Database migrations applied cleanly to ${config.sqlitePath}`);

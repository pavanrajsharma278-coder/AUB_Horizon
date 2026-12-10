import { loadConfig } from './config/env.js';
import { applyMigrations, openDatabase } from './db/database.js';
import { buildServices, createApp } from './app.js';

const config = loadConfig();
const db = openDatabase(config.sqlitePath);
applyMigrations(db);

const services = buildServices(db, config);
const app = createApp(services);

const server = app.listen(config.port, () => {
  console.log(
    `Secure Examination Platform API listening on http://localhost:${config.port} (env=${config.nodeEnv}, sms=${services.smsProvider.name})`
  );
});

// Continuous background integrity verification (every 60s)
const integrityInterval = setInterval(() => {
  try {
    services.paperService.verifyAllCurrentPapersIntegrity();
  } catch (err) {
    console.error('[INTEGRITY MONITOR ERROR]', (err as Error).message);
  }
}, 60_000);
integrityInterval.unref();

process.on('SIGINT', () => {
  clearInterval(integrityInterval);
  server.close(() => {
    db.close();
    process.exit(0);
  });
});

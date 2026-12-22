import { createWorker } from '../src/server.mjs';
import { initWorld, openStore, validateOrigin, world } from '../src/store.mjs';

process.umask(0o077);
const origin = validateOrigin(process.env.PRICKLYPAIR_ORIGIN).origin;
const db = openStore();
try {
  db.exec('BEGIN IMMEDIATE');
  if (!db.prepare('SELECT 1 FROM worlds LIMIT 1').get()) {
    initWorld(db, 'pricklypair', origin);
  }
  if (world(db).origin !== origin) {
    throw new Error('PRICKLYPAIR_ORIGIN differs from the stored origin. Restore the previous origin or use pricklypair config origin for an intentional change.');
  }
  db.exec('COMMIT');
} catch (error) {
  db.close(); // Closing rolls back any open initialization transaction.
  throw error;
}

const server = createWorker({ db, host: '0.0.0.0', port: 8787 });
server.once('listening', () => console.log('pricklypair worker ready at', origin));
const stop = () => server.close(() => db.close());
process.once('SIGINT', stop);
process.once('SIGTERM', stop);

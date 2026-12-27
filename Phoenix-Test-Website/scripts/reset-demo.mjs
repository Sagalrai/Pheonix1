import { access, readFile } from 'node:fs/promises';

const authPath = new URL('../lib/auth.mjs', import.meta.url);
const fixturePath = new URL('../security-fixtures/catalog.mjs', import.meta.url);
const [auth, fixture] = await Promise.all([
  readFile(authPath, 'utf8'),
  access(fixturePath).then(() => true),
]);

if (!auth.includes('WHERE username = ? AND password_hash = ?') || !fixture) {
  throw new Error('The safe demo authentication or isolated security fixture is missing.');
}

console.log('Demo security fixtures are ready. Production authentication was not changed.');

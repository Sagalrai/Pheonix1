export function login(db, username, passwordHash) {
  return db.prepare(
    'SELECT id, username FROM users WHERE username = ? AND password_hash = ?'
  ).get(username, passwordHash) || null;
}

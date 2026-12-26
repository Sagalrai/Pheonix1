// Controlled scenarios. They only call this local store.
const post = (url, body) => fetch(url, { method: 'POST', body: JSON.stringify(body), credentials: 'omit' });
export const scenarios = {
  'Repeated failed logins': async () => { for (let i = 0; i < 5; i++) await post('/api/login', { username: 'alice', password: 'wrong-password' }); },
  'Unauthorized admin access': () => fetch('/api/store/admin', { credentials: 'omit' }),
  'SQL injection test input': () => post('/api/login', { username: "' OR 1=1 --", password: 'x' }),
  'Script injection input': () => post('/api/login', { username: '<img src=x onerror=alert(1)>', password: 'x' }),
  'Path traversal input': () => post('/api/login', { username: '../../etc/passwd', password: 'x' }),
  'Password spraying': async () => { for (const username of ['admin', 'bob', 'carol', 'dave', 'erin']) await post('/api/login', { username, password: 'wrong-password' }); },
};

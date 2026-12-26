// Puts the deliberate SQL injection back into lib/auth.mjs so the demo can be run again.
import { copyFileSync } from 'node:fs';

copyFileSync(new URL('../test/fixtures/auth.vulnerable.mjs', import.meta.url), new URL('../lib/auth.mjs', import.meta.url));
console.log('lib/auth.mjs is vulnerable again. Scan the project in Phoenix.');

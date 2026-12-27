"""Plain-language attack and fix guidance per scanner rule. Works with AI turned off."""

SEVERITY_SCORE = {"critical": 40, "high": 30, "medium": 20, "low": 10}
CONFIDENCE_SCORE = {"high": 6, "medium": 3, "low": 0}


def _g(title, attack, example, steps, safe_code, test, kinds=()):
    return {"title": title, "attack": attack, "example": example, "fix_steps": steps,
            "safe_code": safe_code, "test": test, "attack_kinds": list(kinds)}


GUIDES = {
    "phoenix.sql-injection": _g(
        "SQL injection",
        "Someone types SQL into a normal field. Because it is pasted into the query, the database runs it: they can sign in without a password or read other tables.",
        "A username such as  ' OR 1=1 --",
        ["Put ? placeholders in the query and pass values separately.", "Give the database account only the access the app needs.", "Don't show database errors to visitors."],
        "db.prepare('SELECT id FROM users WHERE username = ?').get(username)",
        "Send the example input on your local copy. It must be rejected like any wrong username.",
        ["SQL injection"]),
    "phoenix.xss-html-sink": _g(
        "Cross-site scripting",
        "An attacker saves or links text containing markup. When another person opens the page, their browser runs it as your site and can act with their session.",
        "A display name such as  <img src=x onerror=alert(1)>",
        ["Render user text as text, not HTML.", "If HTML is required, clean it with a maintained sanitiser.", "Add a Content-Security-Policy header."],
        "element.textContent = name;",
        "Enter the example. You should see it as literal text and no pop-up.",
        ["Script injection (XSS)"]),
    "phoenix.command-injection": _g(
        "Command injection",
        "Input reaches a shell, so characters like ; or && start a second command that runs with your server's permissions.",
        "A file name such as  report.txt; whoami",
        ["Use execFile or spawn with an argument list and no shell.", "Allow only known values or a strict pattern."],
        "execFile('convert', [inputPath, outputPath])",
        "Send the example. Only the intended program should run, or the request should be rejected.",
        ["Command injection"]),
    "phoenix.code-injection": _g(
        "Code injection",
        "Text from a request is executed as JavaScript. The sender controls what your server does.",
        "An expression such as  process.version",
        ["Remove eval and new Function.", "Parse data with JSON.parse and validate its shape."],
        "const data = JSON.parse(input);",
        "Send the example. The server must never evaluate it.",
        ["Command injection"]),
    "phoenix.path-traversal": _g(
        "Path traversal",
        "A file name containing ../ walks out of the intended folder, exposing configuration files or overwriting code.",
        "A file parameter such as  ../../package.json",
        ["Resolve the full path and check it starts inside the allowed folder.", "Better: map IDs to files instead of accepting paths."],
        "const full = path.resolve(ROOT, name);\nif (!full.startsWith(ROOT + path.sep)) throw new Error('Not allowed');",
        "Request the example. You should get an error, not the file.",
        ["Path traversal"]),
    "phoenix.ssrf": _g(
        "Server-side request forgery",
        "The visitor picks the address your server calls, so they can reach internal services and cloud metadata that are closed to the outside.",
        "A url parameter pointing at  http://127.0.0.1:8000/health",
        ["Allow only a fixed list of hosts.", "Refuse private and loopback addresses, including after redirects."],
        "if (!ALLOWED_HOSTS.has(new URL(target).hostname)) throw new Error('Not allowed');",
        "Send the example. The server must refuse to call it.",
        ["Internal address probe"]),
    "phoenix.hardcoded-secret": _g(
        "Secret in source code",
        "Anyone who sees the code, a backup or the git history can use the credential.",
        "Searching the repository for 'password' or 'key'",
        ["Change (rotate) the exposed secret first.", "Load it from an environment variable or secret store.", "Keep .env files out of git."],
        "const apiKey = process.env.API_KEY;",
        "Search the code and git history. The old value must no longer work."),
    "phoenix.weak-hash": _g(
        "Weak hashing",
        "MD5 and SHA-1 are fast and broken. Leaked password hashes can be cracked quickly.",
        "Offline guessing against a stolen database",
        ["For passwords use scrypt, bcrypt or argon2 with a unique salt.", "For integrity checks use SHA-256."],
        "scryptSync(password, userSalt, 64)",
        "Confirm that no md5 or sha1 calls remain."),
    "phoenix.insecure-deserialization": _g(
        "Unsafe deserialization",
        "A crafted payload is turned into live objects or functions, which can run code on the server.",
        "A serialised object containing a function",
        ["Use JSON.parse.", "Check the fields and types before using them."],
        "const data = schema.parse(JSON.parse(body));",
        "Send data with unexpected fields. It must be rejected."),
    "phoenix.hardcoded-password-check": _g(
        "Password written in code",
        "Whoever reads the code can sign in, and the password cannot be changed without a release.",
        "Signing in with the value found in the source",
        ["Store a salted password hash and compare against it.", "Change the exposed password."],
        "const ok = timingSafeEqual(scryptSync(password, user.salt, 64), user.hash);",
        "The old hard-coded password must stop working.", ["Password guessing"]),
    "phoenix.possible-idor": _g(
        "Missing ownership check",
        "A signed-in user changes an ID in the address or body and sees someone else's record.",
        "Changing  /orders/41  to  /orders/42",
        ["Include the signed-in user's ID in the lookup.", "Return 404 when it does not belong to them."],
        "db.prepare('SELECT * FROM orders WHERE id=? AND user_id=?').get(id, me.id)",
        "Sign in as one user and request another user's record.", ["Access control violation"]),
    "phoenix.wildcard-cors": _g(
        "Any website can call this service",
        "A page on another site can make requests to your API from a visitor's browser.",
        "A fetch() from an unrelated website",
        ["List the exact origins you trust."],
        "cors({ origin: ['https://app.example.com'] })",
        "A request with an unknown Origin should get no CORS permission."),
    "phoenix.sensitive-response-field": _g(
        "Private data in a response",
        "Password hashes or keys sent to the browser can be read by anyone who can call the endpoint.",
        "Opening the network tab and reading the JSON",
        ["Return only the fields the screen needs."],
        "return res.json({ id: user.id, name: user.name });",
        "Call the endpoint and check the response body."),
    "phoenix.unprotected-session-cookie": _g(
        "Weak session cookie",
        "A cookie without protections can be read by scripts, sent over plain HTTP or used from other sites.",
        "Stealing the session through an injected script",
        ["Set HttpOnly, Secure and SameSite=Lax or Strict."],
        "'sid=...; HttpOnly; Secure; SameSite=Strict; Path=/'",
        "Check the cookie flags in browser developer tools."),
    "phoenix.unrestricted-upload": _g(
        "Unlimited file upload",
        "Large or executable files can fill the disk or end up being served back to visitors.",
        "Uploading a very large file, or a .html file",
        ["Limit size and count.", "Allow only needed types and rename files.", "Store uploads outside the web root."],
        "multer({ limits: { fileSize: 2_000_000, files: 1 } })",
        "Upload an oversized file. It must be refused."),
    "phoenix.open-redirect": _g(
        "Open redirect",
        "A link on your domain sends people to a fake sign-in page.",
        "?next=https://example.org",
        ["Allow only relative paths or a fixed list of addresses."],
        "const next = /^\\/(?![\\/\\\\])/.test(value) ? value : '/';",
        "Use the example. You should stay on your own site."),
    "phoenix.tls-disabled": _g(
        "HTTPS checks turned off",
        "Someone on the network can impersonate the server you call and read or change the traffic.",
        "A forged certificate on a shared network",
        ["Remove the override.", "For private certificates, supply your CA instead."],
        "new https.Agent({ ca: fs.readFileSync('ca.pem') })",
        "Connect to a self-signed server. It must fail."),
    "phoenix.jwt-none": _g(
        "Unsigned tokens accepted",
        "Anyone can write their own token, including one that says they are an admin.",
        "A token with alg set to none",
        ["Require one signing algorithm and a strong secret."],
        "jwt.verify(token, secret, { algorithms: ['HS256'] })",
        "An unsigned token must be rejected.", ["Access control violation"]),
    "phoenix.weak-random": _g(
        "Guessable secret",
        "Math.random is predictable, so reset codes and session IDs can be guessed.",
        "Predicting the next token from earlier ones",
        ["Use the crypto module."],
        "const token = randomBytes(32).toString('hex');",
        "Confirm Math.random is not used for anything secret."),
    "phoenix.mass-assignment": _g(
        "Mass assignment",
        "Request-controlled fields are copied onto a model without an explicit allowlist.",
        "A model update that accepts the complete request body",
        ["Select editable properties explicitly.", "Validate each value.", "Authorize sensitive fields separately."],
        "db.update(id, { displayName: validatedDisplayName });",
        "Submit an unexpected field and confirm that it cannot change the stored model."),
    "phoenix.route-without-rate-limit": _g(
        "Missing rate limiting",
        "A state-changing route declaration does not show a visible rate-limit middleware.",
        "A route configured without a per-identity request quota",
        ["Apply a per-route and per-identity limiter.", "Set burst and sustained limits.", "Monitor rejections."],
        "router.post(path, rateLimit(policy), handler);",
        "Review the complete route chain and verify limits under normal and burst traffic."),
    "phoenix.disabled-content-security-policy": _g(
        "Missing security header policy",
        "The security-header configuration explicitly disables Content Security Policy.",
        "A browser response without an intended Content Security Policy",
        ["Enable CSP.", "Start with a restrictive policy and refine required sources.", "Verify deployed response headers."],
        "helmet({ contentSecurityPolicy: { directives: policy } });",
        "Inspect the deployed response headers and confirm the intended policy is present."),
    "phoenix.improper-error-response": _g(
        "Improper error handling",
        "An internal exception message is sent directly to the caller.",
        "An HTTP error response containing internal exception details",
        ["Return a generic error message.", "Log diagnostic details server-side with access controls.", "Avoid logging secrets."],
        "return res.status(500).send('Request could not be completed');",
        "Trigger a controlled application error and verify the response does not reveal internals."),
    "phoenix.weak-input-validation": _g(
        "Weak input validation",
        "Converting request input to a number does not establish that the value is finite or within an allowed range.",
        "A parsed number used without a business-range check",
        ["Check that the value is finite.", "Enforce explicit lower and upper bounds.", "Validate business constraints before use."],
        "const quantity = Number(input);\nif (!Number.isInteger(quantity) || quantity < 1 || quantity > MAX_QUANTITY) throw new Error('Invalid quantity');",
        "Test missing, malformed, out-of-range, and boundary values."),
    "phoenix.unsafe-serializer-dependency": _g(
        "Unsafe deserialization dependency",
        "The imported serializer can interpret serialized input as live object state.",
        "Importing a general-purpose serializer for untrusted records",
        ["Remove the unsafe serializer.", "Use JSON parsing.", "Validate data against an explicit schema."],
        "const record = schema.parse(JSON.parse(input));",
        "Review imports and ensure externally supplied serialized values are treated as data."),
}

GUIDES["phoenix.sql-string-building"] = GUIDES["phoenix.sql-injection"]

GENERIC = _g("Security issue", "The scanner matched a risky pattern.", "", ["Review the highlighted line."], "", "Scan again after changing it.")


def guide_for(rule_id):
    return GUIDES.get(rule_id or "", GENERIC)


def enrich(finding, observed):
    """Attach guidance and a priority score. `observed` maps attack kind -> count seen in monitoring."""
    guide = guide_for(finding.get("rule_id"))
    seen = sum(observed.get(kind, 0) for kind in guide["attack_kinds"])
    score = (SEVERITY_SCORE.get(finding.get("severity"), 10)
             + CONFIDENCE_SCORE.get(finding.get("confidence"), 0)
             + (25 if seen else 0))
    return {**finding, "guide": guide, "attacks_seen": seen, "priority": score}

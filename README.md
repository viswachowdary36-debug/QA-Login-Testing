# QA Login Testing

## Run locally

1. Install Node.js 22 or later.
2. Install dependencies with `npm install`.
3. Copy `.env.example` to `.env`.
4. Generate a session secret with:

   ```powershell
   node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
   ```

   Put the generated value after `SESSION_SECRET=` in `.env`.
5. Start the server with `npm start`.
6. Open <http://localhost:3000>.
7. Create an account, then log in and log out.

The SQLite database is created locally as `users.sqlite` and is ignored by Git.
Passwords are stored as bcrypt hashes, not plaintext.

## Tests

Run `npm test`.

This is a local learning project. Before production use, replace the in-memory
session store with a persistent session store and deploy behind HTTPS.

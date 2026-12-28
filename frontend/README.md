# Password Manager — frontend

The browser client of the password manager. All key derivation, encryption and
decryption happens here; the backend only ever sees ciphertext and public keys.

## Run

Requirements: Node.js 22+, npm 11+, and the backend running (see the root README).

```bash
npm install
npm run dev            # http://localhost:5173, proxies /api to the backend
```

The dev server forwards `/api/*` to `http://localhost:3000` (prefix stripped).
Point it elsewhere with `BACKEND_URL`, e.g. `BACKEND_URL=http://localhost:3001 npm run dev`.

## Checks

```bash
npm run lint
npx tsc -b
npm run build
npm run test:unit      # crypto module (Node, no browser)
npm test               # component tests in headless Chromium (first: npx playwright install chromium)
```

## Layout

- `src/lib/crypto.ts`: Argon2id, HKDF, AES-GCM, RSA-OAEP and the ciphertext formats (`v1`, `r1`, `h1`)
- `src/lib/auth.ts`: first-run setup, sign-in, sign-out
- `src/lib/api.ts`: axios client with cookie refresh
- `src/stores/session-store.ts`: unlocked keys, kept in memory only

## Credits

The UI is based on [shadcn-admin](https://github.com/satnaing/shadcn-admin) by
Sat Naing (MIT License, see `LICENSE`), built on [shadcn/ui](https://ui.shadcn.com).
The demo pages were removed and the app pages were written for this project.

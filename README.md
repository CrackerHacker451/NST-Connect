# NST Connect

Independent, opt-in student directory for Newton School of Technology. Not an official college service.

## Features
- Search approved profiles by name or exact USN without login.
- Required photo, name, USN, program, batch and consent; optional social links.
- Photo preview and client-side resizing; unpublished photos require admin access.
- Admin sign-in, review, approve, reject, return to pending and delete.
- SQLite persistence, scrypt password hashing, HTTP-only sessions, CSRF and rate limiting.

## Local setup

Node.js 22.13+ is required. No npm account or dependencies are required.

    npm run setup
    npm test
    npm start

Visit http://localhost:3000 and http://localhost:3000/admin. Enter a private, unique admin password during setup. Never commit .env or the database.

## Railway deployment

Deploy from this repository, use Node 22 or newer, and set start command to npm start. Attach a persistent volume at /data. Set the following service variables:

- ADMIN_USERNAME: your administrator username
- ADMIN_PASSWORD_HASH: copy only the generated salt:hash value from your local .env
- HOST: 0.0.0.0
- COOKIE_SECURE: 1
- DB_PATH: /data/directory.sqlite

Railway supplies PORT. Generate a public HTTPS domain. Hosting and volume storage may be billed. Use one service instance because sessions are in memory and SQLite is local. Back up the persistent volume. Review the reverse proxy and IP rate-limiting configuration before large-scale launch; the default rate limiter uses the socket address, which can be shared behind a proxy.

## Privacy and review

Students must consent before publication. Verify student identity and photo independently using an authorized college process. A private contact email is visible only to the admin. Exact USN queries can find a profile even when the display of its USN is disabled. Establish a way for students to request corrections or deletion and obtain appropriate permission before opening this directory publicly. Social media links are not OAuth connections. No credentials or actual student records belong in this repository.

## Tests

Run npm test to exercise the API approval workflow, photo gating, CSRF, and admin authentication. The image fixture only tests basic JPEG signature validation; stronger image decoding/validation, browser testing and production security review are recommended before release.

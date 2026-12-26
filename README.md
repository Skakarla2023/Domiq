<<<<<<< HEAD
# DOMIQ — Family Vault (v2.0 security-focused local MVP)

DOMIQ is a local full-stack family document vault. It uses React + Vite, Node.js/Express, bcrypt password hashing, file-backed sessions, JSON metadata, and AES-256-GCM encrypted local file storage.

## Implemented functionality

1. Account registration and login.
2. Family vault creation and one-time family invitations (7-day expiry).
3. Family membership and administrator/member roles.
4. Upload PDF/JPG/PNG files up to 15 MB.
5. File signature checks in addition to MIME checks.
6. AES-256-GCM encryption of files at rest.
7. Family-wide access: verified members of the same family can read FAMILY documents.
8. Owner-only access: only the owner can read/manage OWNER_ONLY documents; admins cannot override.
9. Server-side permission checks on list, download, update and delete operations.
10. Search/filter in the frontend.
11. Emergency pack includes only FAMILY documents explicitly approved by the owner.
12. Activity log, with private-document events filtered from other family members.
13. Optional document expiry date metadata.
14. CSRF token protection for state-changing API requests and same-site strict cookies.
15. Session ID regeneration on login/registration and file-backed session persistence for local development.
16. Security headers, authentication/upload/invitation rate limits, safer file names and restricted local file permissions.

## Requirements

- Node.js 20 or newer
- npm

## Run on Windows

1. Extract the ZIP.
2. Open the `domiq-mvp` folder in VS Code.
3. Open Terminal → New Terminal.
4. Run:

   ```bash
   npm install
   npm run dev
   ```

5. Open `http://127.0.0.1:5173`.

The Vite frontend runs on port 5173 and proxies `/api` requests to the backend on port 4000. Keep the terminal running while using DOMIQ.

## First use

- Select **Create a vault**.
- Enter your name, email, family name and a password of at least 12 characters (maximum 72 UTF-8 bytes).
- To add a member, open **Family members** and generate an invitation.
- The invited person registers using that invitation code.
- Upload test documents and choose FAMILY or OWNER_ONLY visibility.

## Updating from the previous DOMIQ MVP

If you are replacing an existing project folder, first make a backup of both `server/data` and `server/uploads`. The new server attempts to migrate documents created by the previous development build to a newly generated encryption key. If the previous build used a custom `DOMIQ_ENCRYPTION_KEY`, keep that same value in `.env` for the first v2 startup so migration can decrypt the old files. Do not delete the old data or uploads until you have confirmed that your test documents still download.

## Local data and secrets

- `server/data/db.json`: accounts, password hashes, family membership, document metadata and audit records.
- `server/data/.secrets.json`: randomly generated local session and encryption secrets.
- `server/data/sessions/`: local session files.
- `server/uploads/*.enc`: encrypted document bytes.

Back up `server/data` and `server/uploads` together, and protect the backup. If `.secrets.json` is lost, existing sessions and encrypted files may become inaccessible. Never commit this folder to Git.

## Security boundaries — read carefully

This is a **local development MVP, not a production-ready secure document service**. It has stronger protections than the previous iteration, but it has not undergone independent penetration testing or a full threat-model review. Do not upload real Aadhaar cards, medical records, financial records or other sensitive documents yet.

Important remaining production work:

- Replace JSON metadata storage with PostgreSQL, migrations, transactions and concurrency-safe access.
- Replace the local file session store with a managed persistent session store appropriate for the deployment architecture.
- Use HTTPS, a correctly configured reverse proxy, secure cookies, a strict production Content Security Policy and explicit CORS/origin configuration.
- Use a managed KMS/HSM or equivalent key-management system, documented key rotation and tested key recovery. The current local key derivation is for development only.
- Add verified email, MFA/passkeys, secure account recovery and family-member revocation/device management.
- Add malware scanning (quarantine before release), more comprehensive file-format validation and upload abuse controls.
- Add immutable/tamper-evident audit records, monitoring, alerting, tested encrypted backups and disaster recovery.
- Add data retention/deletion controls, privacy notices, consent workflows and review of applicable Indian data-protection requirements.
- Conduct dependency scanning, OWASP ASVS-based verification and independent penetration testing.

## Local-only safety

The API binds to `127.0.0.1` by default. Do not change this to `0.0.0.0`, expose the development server to the internet, or use this build as a hosted family vault.


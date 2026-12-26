# DOMIQ — A Secure Family Document Vault

**One family. One vault. Important documents, always within reach.**

DOMIQ is a family-centric digital document management platform designed to bring important family documents together in one secure and organised space.

## About the Project

In our everyday lives, important documents are often scattered across different places — stored in individual mobile phones, personal computers, email accounts, messaging applications, physical folders and cupboards.

Documents such as identity proofs, educational certificates, medical records, financial documents, insurance policies and other essential records may belong to different family members and are not always easily accessible when needed.

Finding the right document at the right time can become particularly challenging during emergencies, unexpected situations or important administrative procedures.

DOMIQ was conceptualised to address this problem by providing families with a centralised digital space where important documents can be organised, stored and accessed according to clearly defined permissions.

Rather than treating document management as an individual responsibility, DOMIQ approaches it from a family perspective — making essential information easier to organise and access while respecting each member's privacy.

## The Problem We Aim to Solve

Traditional document management often involves several challenges:

- **Scattered storage:** Important documents are distributed across multiple devices, applications and physical locations.
- **Limited accessibility:** Family members may not know where a particular document is stored or how to retrieve it when required.
- **Emergency preparedness:** Accessing essential documents quickly can become difficult during unexpected situations.
- **Privacy concerns:** Not every personal document should be accessible to every family member.
- **Lack of organisation:** Keeping track of document ownership, categories, validity and expiry dates can be difficult.
- **Dependency on individuals:** Important family information may remain inaccessible when the person who maintains it is unavailable.

## Our Solution — DOMIQ

DOMIQ provides a shared family vault with individual member identities and permission-based document access.

The platform follows a simple principle: family members should be able to access documents that are meant to be shared, while personal documents should remain under the control of their respective owners.

Every family has a central vault, with documents organised around family membership and ownership.

DOMIQ introduces two primary visibility levels:

- **FAMILY:** Accessible to verified members of the same family.
- **OWNER_ONLY:** Accessible exclusively to the document owner, including when another family member has administrator privileges.

The platform also introduces an emergency document pack that includes only family documents explicitly approved by their owners.

The goal is to make document organisation, retrieval and family preparedness simpler without compromising individual privacy.

## Key Features

1. Account registration and login.
2. Family vault creation and one-time family invitations with seven-day expiry.
3. Family membership with administrator and member roles.
4. Upload PDF, JPG and PNG documents up to 15 MB.
5. File signature validation in addition to MIME-type checks.
6. AES-256-GCM encryption of files at rest.
7. Family-wide access for verified members of the same family.
8. Owner-only access for personal documents, without administrator override.
9. Server-side permission checks for listing, downloading, updating and deleting documents.
10. Document search and filtering.
11. Emergency pack containing only explicitly approved FAMILY documents.
12. Activity log with privacy-aware filtering.
13. Optional document expiry date tracking.
14. CSRF protection for state-changing API requests.
15. Session ID regeneration during registration and login.
16. Security headers, authentication/upload/invitation rate limits and safer file handling.

## Technology Stack

| Component | Technology |
|---|---|
| Frontend | React.js |
| Build Tool | Vite |
| Backend | Node.js, Express.js |
| Authentication | bcrypt password hashing |
| Session Management | Express Session, File-based Session Store |
| Database | JSON-based metadata storage |
| File Encryption | AES-256-GCM |
| Security | Helmet, CSRF protection, Rate Limiting |
| Version Control | Git and GitHub |

## Application Architecture

DOMIQ follows a frontend-backend architecture.

- **Frontend:** Provides the user interface for authentication, family management, document uploads, search and document access.
- **Backend:** Handles authentication, family membership, document management and access-control enforcement.
- **Metadata storage:** Maintains account information, family relationships, document metadata and activity records.
- **Encrypted file storage:** Stores uploaded document contents in encrypted form.
- **Security layer:** Enforces authentication, session management, CSRF protection and document-level permissions.

## Project Requirements

- Node.js 20 or newer
- npm

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/Skakarla2023/Domiq.git
cd Domiq
```

### 2. Install dependencies

```bash
npm install
```

### 3. Start the application

```bash
npm run dev
```

### 4. Open DOMIQ

Visit:

`http://127.0.0.1:5173`

The Vite frontend runs on port 5173 and proxies API requests to the Express backend on port 4000.

Keep the terminal running while using the application.

## First-Time Usage

1. Select **Create a vault**.
2. Enter your name, email, family name and password.
3. Create your family vault.
4. Navigate to Family Members to generate an invitation.
5. Invite other family members using the generated invitation code.
6. Upload documents and select their visibility: FAMILY or OWNER_ONLY.

Passwords must contain at least 12 characters and must not exceed 72 UTF-8 bytes.

## Data Storage and Encryption

DOMIQ uses AES-256-GCM encryption for uploaded documents at rest.

Local development data is maintained in the following locations:

- `server/data/db.json` — accounts, password hashes, family membership, document metadata and audit records.
- `server/data/.secrets.json` — locally generated session and encryption secrets.
- `server/data/sessions/` — persistent local session files.
- `server/uploads/` — encrypted document files.

The database, secrets and uploaded documents are local runtime data and must not be committed to GitHub.

Back up `server/data` and `server/uploads` together. Losing the encryption secrets can make previously encrypted documents inaccessible.

## Security and Privacy

Security and individual privacy are important design considerations in DOMIQ.

The application implements:

- Password hashing using bcrypt.
- AES-256-GCM file encryption.
- Server-side access-control validation.
- Family membership-based document access.
- Owner-only restrictions that administrators cannot override.
- CSRF protection and secure session-cookie settings.
- File signature validation.
- Rate limiting and security headers.
- Privacy-aware activity logging.

### Important Security Disclaimer

**DOMIQ v2.0 is a local development MVP, not a production-ready secure document service.**

Although the current implementation includes several security measures, it has not undergone independent penetration testing or a complete threat-model review.

Do not upload real Aadhaar cards, medical records, financial records or other sensitive personal documents at this stage.

Before production deployment, the following improvements are necessary:

- Replace JSON metadata storage with PostgreSQL, database migrations and transactions.
- Introduce an appropriate managed session store.
- Implement HTTPS and production-grade deployment configuration.
- Introduce managed key management using KMS/HSM or an equivalent solution.
- Implement verified email, MFA/passkeys and secure account recovery.
- Introduce malware scanning and more comprehensive file validation.
- Implement tamper-evident audit records and monitoring.
- Establish encrypted backups, recovery and key-rotation procedures.
- Introduce data retention, deletion and consent-management workflows.
- Review applicable Indian data-protection requirements.
- Conduct dependency security scanning and independent penetration testing.

The current API binds to `127.0.0.1` by default. Do not expose this development build to the internet or use it as a hosted family vault.

## Future Scope

DOMIQ is intended to evolve beyond basic document storage.

Potential future enhancements include:

- OCR-based document text extraction.
- AI-assisted document classification and organisation.
- Automatic identification of important document details and expiry dates.
- Search across document contents.
- Passkey and biometric-device authentication.
- Emergency-readiness features and improved document retrieval.
- Secure cloud storage and multi-device synchronisation.
- Improved document sharing with consent-based permissions.

These are proposed enhancements and are not all implemented in the current version.

## Project Status

**Current Version:** 2.0 — Security-focused Local MVP

DOMIQ is under active development. The current version establishes the foundation for family-based document management, access control, encrypted local storage and emergency document organisation.

More features and production-grade security improvements are planned.

---

**DOMIQ — Because important family documents should never be difficult to find when they matter most.**

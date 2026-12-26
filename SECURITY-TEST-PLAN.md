# DOMIQ v2.0 — Security verification checklist

Run these tests locally with two browser profiles (or one normal and one private window), using dummy documents only.

## Account and family boundary

- [ ] Register Family A administrator.
- [ ] Generate an invitation and register Family A member B with it.
- [ ] Register a separate Family B account.
- [ ] Confirm Family A users can see Family A shared documents.
- [ ] Confirm Family B cannot list or download Family A documents, even if given a document ID.
- [ ] Confirm an invalid or expired invitation is rejected.
- [ ] Confirm an invitation can be used only once.

## Document permissions

- [ ] Upload a FAMILY document as member B; confirm the administrator and other family member can list/download it.
- [ ] Upload an OWNER_ONLY document as member B; confirm the administrator cannot list, download, update or delete it.
- [ ] Confirm member B can access their own OWNER_ONLY document.
- [ ] Change a FAMILY document to OWNER_ONLY and confirm it disappears for other members on their next list request.
- [ ] Confirm OWNER_ONLY documents cannot be included in the emergency pack.
- [ ] Confirm the audit feed does not reveal another member's owner-only document events.

## Request and upload protection

- [ ] Send a state-changing API request without `x-csrf-token`; expect HTTP 403.
- [ ] Send a request with an incorrect Origin; expect HTTP 403.
- [ ] Upload a file with a fake `.pdf` extension and non-PDF contents; expect rejection.
- [ ] Upload a file larger than 15 MB; expect rejection.
- [ ] Try more than the allowed authentication attempts; expect rate limiting.
- [ ] Log out and confirm authenticated API requests return HTTP 401.

## Data-at-rest checks

- [ ] Upload a dummy PDF.
- [ ] Inspect its corresponding `.enc` file in `server/uploads`; it should not contain the original readable PDF text.
- [ ] Confirm the local secrets file is generated and is not committed to Git.
- [ ] Stop and restart DOMIQ; confirm the same test document can still be decrypted.

## Release gate

Do not use real family documents until the project has:
- PostgreSQL and migrations with tested backup/restore.
- Production-grade key management and key recovery.
- HTTPS, production session storage and deployment hardening.
- Email verification, MFA/passkeys and account recovery.
- Malware scanning and stronger file validation.
- Independent security review / penetration testing.
- Privacy and legal review for the intended deployment.

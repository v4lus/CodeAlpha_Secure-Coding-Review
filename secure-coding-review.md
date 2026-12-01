# Secure Coding Review: OWASP Juice Shop

**Review date:** 1 December 2026  
**Language:** TypeScript (Node.js, Express, and Angular)  
**Application:** OWASP Juice Shop, a deliberately insecure e-commerce training application  
**Reviewed source:** [`juice-shop/juice-shop` at commit `bbcf269708853b5b0456566e66f812e9104117cc`](https://github.com/juice-shop/juice-shop/commit/bbcf269708853b5b0456566e66f812e9104117cc)

## Scope and approach

The local project contains a phishing-awareness presentation but no application source code. The assignment asks for a language and application to audit, so this review uses OWASP Juice Shop as the selected TypeScript application. The presentation was treated as project reference material, not as code to audit, and was left unchanged.

I manually inspected authentication, SQL query construction, basket retrieval and authorization, JWT key handling, and password storage in the pinned source revision. This is a focused static code review; I did not run the application, exploit the findings, scan dependencies, or claim complete coverage of the repository.

OWASP describes Juice Shop as intentionally insecure and built for security training. The findings below are therefore useful examples for the assignment, not claims that the project maintainers left undisclosed defects in a production application. Severity describes the likely impact if the same code were used in a real shop.

## Summary

| ID | Finding | Severity | Main risk |
|---|---|---:|---|
| F-01 | SQL injection in login and product search | High | Authentication bypass or unintended database reads |
| F-02 | Basket access is not restricted to its owner | High | One signed-in user can retrieve another user's basket |
| F-03 | JWT signing private key is embedded in source | Critical | Anyone with the source can forge tokens if the paired public key is trusted |
| F-04 | Passwords are stored with unsalted MD5 | Medium | A database leak enables fast offline password guessing |

## Findings and remediation

### F-01 — SQL injection in login and product search

**Severity:** High · **CWE-89: Improper Neutralization of Special Elements used in an SQL Command**

The login handler inserts the request's email directly into a SQL template string, and the product-search handler inserts the `q` query value into another SQL template string. The values can change the SQL syntax instead of remaining data. The login query can undermine the email/password check; the search query can return data outside the intended product search, depending on the database and query behavior.

**Evidence:** [`routes/login.ts:34`](https://github.com/juice-shop/juice-shop/blob/bbcf269708853b5b0456566e66f812e9104117cc/routes/login.ts#L34) · [`routes/search.ts:23`](https://github.com/juice-shop/juice-shop/blob/bbcf269708853b5b0456566e66f812e9104117cc/routes/search.ts#L23)

**Remediation:** Keep SQL structure fixed and bind every user-controlled value with Sequelize replacements/bind parameters or ORM methods. For login, look up the account by email and verify the supplied password with a password-hashing library rather than building a SQL predicate from request data. Keep query length limits, but do not treat input validation or manual escaping as a substitute for parameter binding.

**Validation to add:** Confirm that SQL metacharacters in email and search terms are handled as literal values, that invalid credentials never authenticate, and that search results stay within the intended product set.

### F-02 — Basket retrieval does not enforce ownership

**Severity:** High · **CWE-639: Authorization Bypass Through User-Controlled Key**

The basket endpoint requires a valid signed-in user, but `retrieveBasket` looks up the basket using only the caller-controlled path ID and returns the result. It does not compare the basket's `UserId` with the authenticated user's ID (or verify that the ID matches the user's basket claim). Authentication alone does not authorize access to another user's basket.

**Evidence:** The route applies authentication at [`server.ts:429`](https://github.com/juice-shop/juice-shop/blob/bbcf269708853b5b0456566e66f812e9104117cc/server.ts#L429) and dispatches the request at [`server.ts:640`](https://github.com/juice-shop/juice-shop/blob/bbcf269708853b5b0456566e66f812e9104117cc/server.ts#L640). The handler queries by `id` and returns the basket without an ownership check at [`routes/basket.ts:18-32`](https://github.com/juice-shop/juice-shop/blob/bbcf269708853b5b0456566e66f812e9104117cc/routes/basket.ts#L18-L32). The basket model stores a `UserId` at [`models/basket.ts:20-31`](https://github.com/juice-shop/juice-shop/blob/bbcf269708853b5b0456566e66f812e9104117cc/models/basket.ts#L20-L31).

**Remediation:** Derive the user identity from the verified server-side session, then query for both the requested basket ID and that user's ID. If the basket does not belong to the caller, return a consistent `404` or `403` response without serializing its contents. Apply the same object-level check to every read, update, checkout, and coupon operation that accepts a basket ID.

**Validation to add:** With two separate accounts, verify that one account cannot read or change the other account's basket by changing the path ID. Include checks for checkout and coupon routes as well as basket retrieval.

### F-03 — JWT signing private key is embedded in source

**Severity:** Critical · **CWE-321: Use of Hard-coded Cryptographic Key**

`lib/insecurity.ts` contains an RSA private key as a source-code string. The same module uses that key to sign RS256 tokens, while authorization verifies tokens with a public key read from the repository. Anyone who can read the source can obtain the signing key; if the paired public key is trusted by a deployed instance, that enables forged tokens and user impersonation.

**Evidence:** [`lib/insecurity.ts:20-21`](https://github.com/juice-shop/juice-shop/blob/bbcf269708853b5b0456566e66f812e9104117cc/lib/insecurity.ts#L20-L21) · [`lib/insecurity.ts:52-55`](https://github.com/juice-shop/juice-shop/blob/bbcf269708853b5b0456566e66f812e9104117cc/lib/insecurity.ts#L52-L55)

**Remediation:** Treat the committed key as compromised: generate a new signing key, invalidate tokens signed with the old key, and remove the key from source and deployment artifacts. Load signing material from a managed secret store or protected deployment configuration. Use separate keys per environment, restrict accepted algorithms, and establish a rotation process. Removing the key from the latest source alone does not make the old key secret again.

**Validation to add:** Ensure the application refuses to start without externally supplied signing material, confirm no committed files or build artifacts contain private keys, and verify tokens signed by the retired key are rejected.

### F-04 — Passwords are stored using unsalted MD5

**Severity:** Medium · **CWE-916: Use of Password Hash With Insufficient Computational Effort**

The shared password helper uses MD5, and the user model applies it directly when storing a clear-text password. MD5 is fast and the result is deterministic; there is no per-password salt or work factor. If the user table is exposed, attackers can test guesses at high speed and identify accounts that reused the same password.

**Evidence:** [`lib/insecurity.ts:41`](https://github.com/juice-shop/juice-shop/blob/bbcf269708853b5b0456566e66f812e9104117cc/lib/insecurity.ts#L41) · [`models/user.ts:70-74`](https://github.com/juice-shop/juice-shop/blob/bbcf269708853b5b0456566e66f812e9104117cc/models/user.ts#L70-L74) · [`routes/login.ts:34`](https://github.com/juice-shop/juice-shop/blob/bbcf269708853b5b0456566e66f812e9104117cc/routes/login.ts#L34)

**Remediation:** Replace the general-purpose MD5 digest with a maintained password-hashing library using Argon2id (or an appropriate supported alternative) with a unique salt and cost settings tuned for the deployment. Rehash passwords after successful sign-in when the stored format is legacy, and require resets for accounts that cannot be safely migrated. Keep password verification out of SQL string construction.

**Validation to add:** Verify that new passwords use the configured adaptive hash, that equal passwords produce different stored hashes, and that existing accounts can migrate without logging plaintext passwords.

## Secure coding practices to carry forward

- Bind untrusted values in every SQL query; keep identifiers and sort options in fixed allowlists.
- Authorize each requested object on the server for every operation, even after authentication succeeds.
- Keep private keys and other secrets out of source control; rotate any secret that has been committed.
- Use adaptive password hashing with unique salts, and plan secure migration from legacy hashes.
- Add static analysis, secret scanning, and negative authorization tests to the development workflow. These complement manual review; they do not replace server-side controls.

## References

- [OWASP Juice Shop project overview](https://owasp.org/projects/juice-shop?tab=overview) — application purpose, training context, and technology.
- [Reviewed source at the pinned commit](https://github.com/juice-shop/juice-shop/tree/bbcf269708853b5b0456566e66f812e9104117cc).
- [OWASP SQL Injection Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html).
- [OWASP Authorization Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html).
- [OWASP Password Storage Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html).
- [OWASP JSON Web Token Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_Cheat_Sheet.html).

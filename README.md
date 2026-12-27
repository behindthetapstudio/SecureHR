# SecureHR: zero trust on Azure with .NET

An HR portal for **Hoysala Cycleworks**, an invented bicycle company in Mysuru. Staff sign in with Microsoft Entra ID
and see only what their role and their place in the company allow. Salaries are encrypted with keys that live in Key
Vault, every sensitive read is audited, and nothing (database, storage, vault, API) is reachable from the internet
except the web app, through Front Door and its firewall.

Part of the free **Behind the Tap** Azure course (Project 5). 16 episodes build it on a laptop, episode 17 runs it in
a real Azure subscription and deletes it again.

## Who sees what

| | Employee | Manager | HR | IT admin |
|---|---|---|---|---|
| Company directory | ✓ | ✓ | ✓ | ✓ |
| Own profile, pay, documents | ✓ | ✓ | ✓ | ✓ |
| Team profiles and leave | | their reporting line | everyone | profiles only (support) |
| Approve leave | | their reporting line, never their own | ✓ | |
| Anyone's pay, payroll export | | | ✓ | **never** |
| Audit log | | | ✓ | ✓ |
| Rotate encryption keys | | | | ✓ |

The rules live in one class, [`AccessPolicy`](src/SecureHR.Core/Access.cs), and the API enforces them on every call.
The web app only uses roles to decide which menu items to show.

## Run it on your laptop (no Azure needed)

```bash
git clone https://github.com/behindthetapstudio/SecureHR && cd SecureHR
./scripts/dev.sh            # API on :5601, web app on http://localhost:5600
```

Pick a person on the sign-in page: Sneha (employee), Rohan (manager), Ananya (HR) or Lakshmi (IT admin), and try to
open someone else's pay. Locally, a dev token issuer stands in for Entra ID (same claims: `roles`, `scp`,
`preferred_username`), SQLite stands in for Azure SQL, files stand in for Key Vault and Blob Storage.

```bash
dotnet test                 # access rules, envelope encryption, and the API with real tokens
./scripts/dev.sh reset      # wipe .data and start fresh
```

## What's inside

```
src/SecureHR.Core   rules (AccessPolicy), envelope encryption (FieldProtector + Key Vault), audit log, documents
src/SecureHR.Api    minimal API: Entra JWT validation, scope + roles, every refusal audited (internal only in Azure)
src/SecureHR.Web    Razor Pages: OpenID Connect sign-in, token acquisition, Microsoft Graph, security headers
infra/main.bicep    VNet, private endpoints, Key Vault, Storage, Azure SQL (free offer), Container Apps, Front Door + WAF, Policy
scripts/            dev.sh (laptop) and azure-live.sh (the real run)
```

## The security choices, in one place

- **Identity, not secrets.** One user-assigned managed identity for Azure SQL, Key Vault and Storage. The web app's
  own credential towards Entra ID is a *federated credential* on that identity: no client secret exists.
- **Least privilege.** App roles in Entra ID; only assigned users can sign in (`appRoleAssignmentRequired`).
  The API needs the `HR.Access` scope *and* the right role *and* the right reporting line.
- **Encrypt what matters.** Salary, bank account and PAN are AES-GCM encrypted with a per-employee data key, wrapped by
  an RSA key in Key Vault. The row id is bound in, so ciphertext can't be moved between rows. Rotation rewraps keys,
  not data.
- **No public endpoints.** SQL, Storage and Key Vault have public access disabled and live behind private endpoints.
  The API has internal ingress only. The web app answers only requests that came through our Front Door (`X-Azure-FDID`).
- **Assume breach.** Every pay view, document open and refusal is audited, in the database and in Log Analytics,
  with an alert on repeated refusals. Uploads are checked by their bytes and stored under random names.
- **Guardrails.** Azure Policy on the resource group (public storage is denied outright), Defender for Cloud's free tier.

Paid-only features (Conditional Access, Privileged Identity Management, Front Door Premium managed rules) are explained
in the episodes but not switched on, so the course stays free.

## Run it on Azure

In Azure Cloud Shell:

```bash
git clone https://github.com/behindthetapstudio/SecureHR && cd SecureHR
./scripts/azure-live.sh entra     # app registration, roles, scope, consent
./scripts/azure-live.sh deploy    # ~10 minutes
./scripts/azure-live.sh finish    # redirect URIs + federated credential
./scripts/azure-live.sh users     # optional: 10 test people with roles and managers
./scripts/azure-live.sh delete    # when you're done: everything goes, including the test users
```

All names, numbers, accounts and IDs in this repository are invented.

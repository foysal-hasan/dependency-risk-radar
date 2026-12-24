# API of Dependency risk radar

Create a key on the account page and send it as `Authorization: Bearer <key>`. Errors have a `code` and a `message` that can be shown to people. A running service describes every field at `/docs`.

| Status | Meaning |
|---|---|
| 202 | Accepted; the result follows in the background |
| 401, 403 | Not signed in, or not allowed |
| 402 | A limit of the plan is reached |
| 404 | Not found, also for things of other customers |
| 409 | Somebody else changed it first |
| 422 | The input cannot be used; the message says why |
| 429 | Too many requests; `Retry-After` says how long to wait |

## Dependency risk radar

| Route | What it does |
|---|---|
| `POST /api/v1/dependency-risk-radar/scans` | Scan dependency files, sent as JSON. This runs in the background: read the scan until its status is no longer `checking`. Nothing is installed or downloaded, and known vulnerabilities are not looked up. |
| `GET /api/v1/dependency-risk-radar/scans` | Scans, the newest first, without the reports. For older ones, send the last id as `before`. |
| `POST /api/v1/dependency-risk-radar/scans/files` | Scan uploaded dependency files, up to 5 MB together. It works like `POST /scans`. |
| `POST /api/v1/dependency-risk-radar/scans/example` | Scan the files of two invented projects with deliberate problems, to try the product with. |
| `GET /api/v1/dependency-risk-radar/scans/{scan_id}` | One scan with its report, once `status` is `ready`, and the AI plan if one was asked for. |
| `DELETE /api/v1/dependency-risk-radar/scans/{scan_id}` | Removes the scan, its report and its plan for good. |
| `POST /api/v1/dependency-risk-radar/scans/{scan_id}/plan` | Sends package names, versions, download addresses and findings to the AI. Read the scan until `plan_status` is no longer `working`. |
| `GET /api/v1/dependency-risk-radar/accepted-names` | Names that resemble a popular package and that a person has checked. At most 500. |
| `POST /api/v1/dependency-risk-radar/accepted-names` | New scans no longer report that this name resembles another. |
| `DELETE /api/v1/dependency-risk-radar/accepted-names/{accepted_id}` | New scans report this name again. |

## Sign in

| Route | What it does |
|---|---|
| `POST /api/v1/auth/register` | Create an account and an organization. Always answers the same, also when the address is known. |
| `POST /api/v1/auth/verify` | Confirm an email address with the token from the message. |
| `POST /api/v1/auth/login` | Sign in and get the session cookie. |
| `POST /api/v1/auth/logout` | End this session. |
| `POST /api/v1/auth/request-reset` | Send a link for a new password, if the account exists. |
| `POST /api/v1/auth/reset` | Choose a new password with the token from the message. Ends every session. |
| `POST /api/v1/auth/accept-invitation` | Join an organization with the token from the invitation. |

## Account

| Route | What it does |
|---|---|
| `GET /api/v1/account/me` | Who is signed in, and for which organization. |
| `GET /api/v1/account/members` | The people in your organization. |
| `POST /api/v1/account/invitations` | Invite somebody by email. Needs the admin role. |
| `DELETE /api/v1/account/members/{user_id}` | Remove somebody from your organization. Needs the admin role. |
| `GET /api/v1/account/api-keys` | Your organization's API keys, without the keys themselves. |
| `POST /api/v1/account/api-keys` | Create a key for your own programs. It is shown only once. |
| `DELETE /api/v1/account/api-keys/{key_id}` | Make a key useless at once. |
| `GET /api/v1/account/ai-usage` | AI cost of your organization this month, and its limit. |
| `GET /api/v1/account/history` | The latest 100 changes to members, keys and plan. |
| `GET /api/v1/products` | The products of this service. |

# Case Study: Broken Access Control — Five Labs, One Root Cause

**Platform:** PortSwigger Web Security Academy · Access control track (Apprentice) · **Result:** 5/5 solved (Dec 2026)
**Tools:** browser, DevTools (view-source, cookie editor). No automated scanners.
**Bug class:** OWASP Top 10 **A01:2021 — Broken Access Control**

> These are PortSwigger's deliberately vulnerable training labs. Lab-generated secrets (API keys) are left out. The "on a real target" sections describe how I apply each pattern in authorised bug bounty testing.

---

## Summary

Broken access control is OWASP's number-one web risk, and it pays out more often than almost any other bug class in bug bounty. I worked through PortSwigger's five Apprentice access control labs, covering both **vertical** escalation (a normal user doing admin things) and **horizontal** escalation (one user reading another's data).

The surface tricks were different each time: a `robots.txt` entry, a JavaScript snippet, an editable cookie, a leaked GUID. The root cause never changed: **the server let the client decide who it was or what it could touch.**

| Lab | Escalation | How I got in | Root cause | CWE |
| --- | --- | --- | --- | --- |
| 1 · Unprotected admin functionality | Vertical | `robots.txt` → `Disallow: /administrator-panel` → opened it | Admin function with no authentication | 306 |
| 2 · User ID controlled by request parameter | Horizontal | `/my-account?id=wiener` → `id=carlos` | Server trusts the client-supplied ID | 639 |
| 3 · Unprotected admin, unpredictable URL | Vertical | Page JS: `if (isAdmin) { href = '/admin-uoqhjd' }` | No authentication + client-side enforcement | 306 / 602 |
| 4 · User role controlled by request parameter | Vertical | Cookie `Admin=false` → `Admin=true` | Role stored in an editable cookie | 565 |
| 5 · User ID controlled by parameter, unpredictable IDs | Horizontal | GUID leaked in blog author links → `?id=<GUID>` | No ownership check; GUIDs aren't access control | 639 / 200 |

---

## Skills demonstrated

- Recon for hidden functionality: `robots.txt`, page source, client-side JavaScript
- Parameter tampering on object references (IDOR) and role flags (cookies)
- Finding identifier leaks to defeat "unguessable" IDs
- Mapping each finding to OWASP and CWE, and separating the **root cause** from the **path in**
- Writing remediation a developer can act on

---

## The labs

### 1 · Unprotected admin functionality — CWE-306

The shop has no admin link, but `robots.txt` asks search engines not to index `/administrator-panel`. That page loads with **no login** and lists users with Delete buttons.

```
User-agent: *
Disallow: /administrator-panel
```

**Lesson:** *hidden is not protected.* `robots.txt` is a polite request to crawlers, and anyone can read it.

### 2 · User ID controlled by request parameter — CWE-639

Logged in as `wiener`, the account page is `/my-account?id=wiener`. Changing it to `id=carlos` shows carlos's account and API key. The server checked *that* I was logged in, never *whose* account I asked for.

**Lesson:** *the client says who; the server must check who.*

### 3 · Unprotected admin functionality with unpredictable URL — CWE-306 (+602, 656)

The admin path is random, but every visitor receives this:

```js
var isAdmin = false;
if (isAdmin) {
   adminPanelTag.setAttribute('href', '/admin-uoqhjd');   // the "secret", in plain sight
}
```

The admin check happens in the **browser**, so the path ships to everyone. The page itself has no authentication.

**Lesson:** *the browser is the attacker's computer.* Anything sent there can be read and changed.

### 4 · User role controlled by request parameter — CWE-565 (+602, 285)

After logging in, the session carries a cookie `Admin=false`. Changing it to `true` in DevTools opens `/admin`.

**Lesson:** *a role the user can edit is a role the user can choose.*

### 5 · User ID controlled by request parameter, with unpredictable user IDs — CWE-639 (+200, 656)

Users are identified by GUIDs, but every blog post links its author to `/blogs?userId=<GUID>`. Carlos's GUID came from his own posts. Putting it into `/my-account?id=` returned his API key. The **administrator's** GUID leaked the same way.

| GUIDs do | GUIDs don't |
| --- | --- |
| Stop guessing and enumeration | Stop someone who **finds** an ID (links, APIs, emails, share URLs) |
| Hide user counts | Replace an **ownership check** |

**Lesson:** *random IDs hide the door number; only an ownership check locks the door.*

---

## Remediation (applies to all five)

1. **Authorize on the server, on every request, from the session.** The server looks up who the user is and what they can do in its own records. It never takes a role, a user ID or an "is admin" flag from the request.
2. **Deny by default.** One central authorization check (middleware) on every protected route, so a new endpoint is locked until someone explicitly allows it.
3. **Check ownership for every object reference:** `if obj.owner != session.user and not session.user.is_admin → 403`. Better still, account pages take no ID at all.
4. **Keep security decisions out of the client.** Hiding links or paths in JS is UI, not security. If state must live client-side, sign it (HMAC, JWT) and verify it every time.
5. **Don't publish internal identifiers.** Public pages use a separate handle or slug.
6. **Test it:** automated tests where user A requests user B's objects and a normal user calls every admin endpoint, all expecting `403`. Monitor for one session touching many IDs.

---

## How I use this on real targets

| Step | What I do |
| --- | --- |
| **Find hidden functionality** | `robots.txt`, `sitemap.xml`, JS bundles (grep for `admin`, `internal`, `role`, `/api/`), source maps, Wayback URLs, wordlist fuzzing |
| **Find object references** | IDs in URLs, paths, JSON bodies, headers and cookies; where IDs leak (author links, APIs, share links, emails) |
| **Find role flags** | Cookies, hidden fields, JSON (`"roleid"`), decoded JWT claims |
| **Test with two accounts I own** | Replay account A's requests with account B's IDs, and with no session at all |
| **Steelman before reporting** | Is the data meant to be public? Is the endpoint really reachable, or does it 401/403? A leaked path alone is informational |
| **Prove without harm** | Read-only evidence on my own test accounts. No destructive admin actions on live programs |

---

## Takeaway

Five labs, one rule: **the server must decide who you are and what you may touch, from its own records, on every request.** Hidden URLs, client-side flags, editable cookies and random IDs are all ways of skipping that decision, and every one of them failed here.

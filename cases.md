# Casebook

What our own hunts taught us. Targets are not named, because some of these bugs may not be fixed yet.
The class in brackets is what Daredevil calls it.

## Bugs we proved

### 1. A parameter written into an inline script [reflected-xss]
- **Pattern:** an OAuth helper page put `state` inside a quoted JavaScript string without escaping it.
- **Found by:** old archived URLs. The page was not linked anywhere.
- **Proof:** `'+alert(document.domain)+'` ran on page load, with no login.
- **What made it worth reporting:** the program did not pay for plain reflected XSS. Another page on the **same origin**
  put a Google token in a global variable before the user agreed, so the XSS could read it from a popup.
- **Lesson:** after any XSS, list what else that origin holds: tokens, consent pages, logged-in actions.

### 2. A `javascript:` filter beaten by a tab [weak-filter]
- **Pattern:** `host.toUpperCase().indexOf("JAVASCRIPT") === 0`, then `location.href = host + ...`.
- **Proof:** `java%2509script:alert(document.domain)//`. The tab was encoded twice because the value passed through a second URL.
- **Lesson:** browsers remove tabs and newlines from URLs. The final `//` comments out whatever the page adds.

### 3. The same code next door had no filter at all [dom-xss]
- **Pattern:** a sister page with the same `callback.js` design never checked the scheme.
- **Lesson:** when one flow has a bug, read every sibling: mail, calendar, storage, old versions.

### 4. Tokens sent to a host from the link [token-leak]
- **Pattern:** `url = data.host + '?token=' + access_token`. A page asked the user to check the address first.
- **Proof:** `https://192.168.1.10:5001@ATTACKER/` was shown as `192.168.1.10`, but the browser went to ATTACKER.
- **Lesson:** text before `@` is a username. Compare what the page **shows** with where the browser **goes**.

### 5. A redirect check that decoded the link first [url-confusion]
- **Pattern:** the code checked `new URL(decodeURIComponent(e))` but navigated to the original `e`. A `startsWith("https:")` guard
  was case-sensitive.
- **Proof:** `HTTPS://TRUSTED%23@example.org/`. Decoded, the host is TRUSTED. As sent, it is example.org.
- **Test it the right way:** put it in the site's redirect parameter, encoded again (`%2523`), while logged in. Pasting it in the
  address bar proves nothing, because then the site is never involved.
- **Controls:** plain `https://example.org/` was refused and a real sister site was allowed. Always show both.
- **Limit:** no token was leaked, so it is a redirect and not an account takeover.

### 6. A side service that checked login but not ownership [idor]
- **Pattern:** the main API refused every cross-account request. A second service behind the same site, which stored bucket
  access policies, accepted any logged-in user's token for any bucket **name**.
- **Found by:** listing every API base path in the site's script and testing each service separately, with two accounts.
- **Proof:** A wrote a policy on B's bucket, then listed, read, wrote and deleted B's files. All were 403 before.
- **Kept safe:** the policy only matched a random secret header, so the bucket was never public. It was removed afterwards.
- **Lesson:** one service that blocks you says nothing about the next one. Test GET, POST, PATCH and DELETE on each, by ID **and** by name.
- **Do not stop at the first 200:** reading a policy is a small bug. Writing one and then opening the file is a critical one.
- **Run a control:** a policy naming one user did nothing, even for a real share. Without that control it looked like "not exploitable".

## Still only leads

- **A settings link opened without a check:** `window.open(settings.support_link)`. It is stored XSS only if the server saves a
  `javascript:` link **and** it runs in another user's session.
- **`callbackUrl` sent to the server unchecked at login:** it needs a real login to see where you land.
- **A route that answers 400 while the others answer 401:** it may read input before checking login. Test with two accounts.

## Not bugs

- A public download archive with a directory listing, when the rules exclude it.
- Four or five random letters after `AKIA` inside base64 data, or a source map with no source in it.
- Archived pages with IDs in the URL that only return the empty app page.
- Markers that come back escaped.

## Before sending

1. Read the paid classes and the exclusions **before** hunting, not after.
2. Repeat the steps in a clean private window. Fake nothing, or say exactly what was faked.
3. Prove impact on your own accounts only. For tokens, show that one exists and its length, not its value.
4. Say what the victim has to click, and what you did not prove.
5. Follow the program's rules on AI help, and be truthful if they ask.

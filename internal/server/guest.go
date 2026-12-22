// Copyright 2026 The porthole Authors
// SPDX-License-Identifier: Apache-2.0

package server

import (
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
)

// The secret travels in the fragment, never in the HTTP request path. A
// deliberate click is required so that link previews cannot spend the code.
const guestJS = `const code = location.hash.slice(1);
history.replaceState(null, "", location.pathname);
const button = document.querySelector("button");
const result = document.querySelector("output");
if (!/^pj_[a-z2-7]{12}_[a-z2-7]{52}$/.test(code)) {
  button.disabled = true;
  result.textContent = "Invalid invitation. Open the complete original link.";
}
button.onclick = async () => {
  button.disabled = true;
  try {
    const response = await fetch("/_porthole/v1/join", {
      method: "POST", credentials: "omit", redirect: "error", cache: "no-store",
      headers: {"Content-Type": "application/json"}, body: JSON.stringify({code})
    });
    if (!response.ok) throw new Error();
    result.textContent = (await response.json()).token;
  } catch {
    result.textContent = "Cannot redeem. Ask the sender to check or replace the invitation.";
  }
};`

func guestPage(w http.ResponseWriter) {
	sum := sha256.Sum256([]byte(guestJS))
	h := w.Header()
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("X-Robots-Tag", "noindex")
	_, _ = io.WriteString(w, `<!doctype html><html lang="en"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Porthole guest access</title><h1>SSH guest access</h1>
<p>Verify the gateway fingerprint with the sender. Use this password only at the SSH gateway prompt.
Your target machine requires a separate login.</p>
<p>This link works once. Save the password before leaving this page. Do not send it back to the chat.</p>
<button>Reveal gateway password</button><p><output></output></p>
<script>`+guestJS+`</script></html>`)
}

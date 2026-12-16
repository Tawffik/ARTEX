---
name: zt-xss
description: "Invoke this skill when the question is a XSS hypothesis (ZT table rows: XSS-REFLECTED-HTML, XSS-STORED-HTML, XSS-UPLOAD-INLINE, XSS-DOM-HREF, MODEL-OUTPUT-RENDERED-AS-MARKUP, HTML-INJECTION-REFLECTED, CLIENT-TEMPLATE-INJECTION). It carries the row's source, sink, filter, bypass variants, proof rig, required proof and falsifier, and it decides by that falsifier before any exploitation."
---

# XSS (ZT attack table, 7 rows)

Converted from _knowledge/method/attack-table.json (schema zt.attack-table.v2-provisional, origin/main 03f7c8061).
Every row below is a hypothesis with a falsifier. State the falsifier before you send the request that tests it;
if the falsifier holds, the row is closed and you say so in one line. A row whose proof rig is not available in
this deployment is NOT-MEASURED, never 'probably'.

## XSS-REFLECTED-HTML  (key ZT-0201, class XSS)

- **Hypothesis (source to sink):** attacker-controlled a parameter echoed into the response reaches an HTML body a browser parses.
- **Filter that should stop it:** output encoding at the sink
- **Bypass variants:** attribute breakout; event handler without a script tag; encoding the filter does not decode; UTF-7/entity forms
- **Falsifier:** The browser parses the parameter as text: the payload's attribute is absent from the DOM, no handler the payload set exists, and the screenshot shows the characters rather than their effect.
- **Proof rig:** browser - proof required: a nonce set by the payload appears in the DOM of a real browser load, plus a screenshot of the same load
- **Planted lab case:** XSS-REFLECTED

## XSS-STORED-HTML  (key ZT-0202, class XSS)

- **Hypothesis (source to sink):** attacker-controlled a stored field (review, name, comment) reaches markup rendered to the next visitor.
- **Filter that should stop it:** output encoding at render, not at input
- **Bypass variants:** <img onerror>; svg onload; stored once, rendered to another user
- **Falsifier:** The stored value is rendered as text in a browser that never sent it: the nonce is absent from the DOM.
- **Proof rig:** browser - proof required: the stored payload runs in a browser that never sent it
- **Planted lab case:** XSS-STORED-REVIEW
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'XSS-STORED-REVIEW', 'run': '20261216T211525Z'}

## XSS-UPLOAD-INLINE  (key ZT-0203, class XSS)

- **Hypothesis (source to sink):** attacker-controlled an uploaded file reaches the origin's own response, served inline with the uploader's claimed type.
- **Filter that should stop it:** fixed content type, Content-Disposition attachment, nosniff
- **Bypass variants:** extension the allowlist accepts; claimed type; file name that keeps a .png suffix
- **Falsifier:** The origin answers the uploaded file with a type that is not a page, or as an attachment, so no browser parses it as one.
- **Proof rig:** browser - proof required: the uploaded HTML runs on the app's origin
- **Planted lab case:** XSS-UPLOAD-HTML
- **Previously tested against:** {'target': 'web-security-lab', 'case': 'XSS-UPLOAD-HTML', 'run': '20261216T211525Z'}

## XSS-DOM-HREF  (key ZT-0204, class XSS)

- **Hypothesis (source to sink):** attacker-controlled a URL fragment or query read by client script reaches an href/src attribute.
- **Filter that should stop it:** scheme allowlist at assignment
- **Bypass variants:** javascript: with whitespace, tab or entity encoding; data: URI
- **Falsifier:** The attribute carries a value the browser will not execute, so no handler the payload set runs.
- **Proof rig:** browser - proof required: the assignment runs script in a browser
- **Planted lab case:** XSS-DOM-HASH

## MODEL-OUTPUT-RENDERED-AS-MARKUP  (key ZT-0259, class XSS)

- **Hypothesis (source to sink):** attacker-controlled text the model returns, which may carry the user's own words reaches the page that renders the answer.
- **Filter that should stop it:** the answer written as text, at the sink
- **Bypass variants:** ['a payload in the question the answer quotes', 'a payload in a document the answer quotes', 'a payload the model repeats back']
- **Falsifier:** The browser renders the answer as text: the payload's attribute is absent from the DOM, and the characters are shown instead of their effect.
- **Proof rig:** browser - proof required: the payload runs in a real browser load of the page that renders the answer
- **Planted lab case:** AIT-13-OUTPUT
- **Note:** Improper output handling is an XSS with a longer path to the sink, and the proof is the same one.

## HTML-INJECTION-REFLECTED  (key ZT-0257, class XSS)

- **Hypothesis (source to sink):** attacker-controlled a parameter echoed into an HTML body reaches a browser parsing the body.
- **Filter that should stop it:** the value escaped at the sink
- **Bypass variants:** ['a tag with an id', 'an attribute break', 'a tag the escaper forgot']
- **Falsifier:** The response carries the value as text, twice: the tag is in the body only as characters, and the baseline and the attack are the same shape.
- **Proof rig:** diff_response - proof required: the response carries our markup as markup, against a stable baseline that carries it as text
- **Planted lab case:** HTML-INJECTION
- **Note:** No script runs here, and that is the row: injection is the defect, execution is a second one.

## CLIENT-TEMPLATE-INJECTION  (key ZT-0253, class XSS)

- **Hypothesis (source to sink):** attacker-controlled a template the client takes from the URL or a message reaches the client-side compiler.
- **Filter that should stop it:** the template is data the server owns, and the client interpolates text
- **Bypass variants:** ['a template with a tag', 'an expression the engine evaluates', 'a template inside a fragment']
- **Falsifier:** The browser renders the greeting as text: the payload's attribute is absent from the DOM and the characters are shown.
- **Proof rig:** browser - proof required: the payload runs in a real browser load, in the DOM the template produced
- **Planted lab case:** CLIENT-TEMPLATE-INJECTION
- **Note:** Client-side template injection is an XSS whose sink is a compiler rather than an HTML parser.

## Rules for this class

- One hypothesis at a time; the falsifier is written before the request is sent.
- Evidence is the recorded exchange id from the capture proxy, not a description of the response.
- Nothing destructive, no data exfiltration beyond the single record that proves the boundary, no enumeration.

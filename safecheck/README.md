# SafeCheck | 安心查

A private-family, bilingual mobile PWA MVP. Chinese by default, English switch, photo/screenshot checking, paste text, clearly labelled sample, local-device speech synthesis, consent-based sharing, emergency guide. No database, analytics, raw input storage or automatic forwarding. Real checks require a server-side OpenAI API key and family access code.

## Run locally
From this folder, run `python3 local_server.py` and open http://127.0.0.1:8000. The sample and emergency guide work without credentials. To test real checks, set environment variables in the shell first (don't commit secrets):
- OPENAI_API_KEY: an OpenAI API project key, billed separately from ChatGPT.
- FAMILY_ACCESS_CODE: a random secret of at least 16 characters; generate with `python3 -c "import secrets; print(secrets.token_urlsafe(24))"`.
- OPENAI_MODEL: optional; default gpt-6.1-terra (verify availability in your account).

The setup code is stored in browser localStorage. The check screen has no password field after provisioning; before provisioning, a family member can use the setup button or open the private URL https://YOUR-DOMAIN/#setup=YOUR-URL-SAFE-SECRET once (fragment is stripped). On iOS standalone Home Screen apps, storage may be separate from Safari: install first, open from Home Screen, and use Set up this device once if needed. Do not send setup links to strangers; they grant access to the AI backend. Clear site data to remove local pairing, or rotate the server-side code to revoke access. No API key goes to the browser. This shared secret is a prototype authentication mechanism, not production authentication.

## Deploy privately for family
1. Put this folder in a private Git repository (do not commit credentials), import it in Vercel with framework preset Other. Static files are in public; api/analyze.py is a Python serverless endpoint.
2. Configure the above environment variables in Vercel. Before enabling live checks, test rate limiting on the API via your host's WAF or a durable rate limiter, restrict access, and set usage alerts/limits in your API project. The app has a request-size limit and a high-entropy access code but no distributed rate limiter. Never publish it widely as-is.
3. Deploy with HTTPS, verify camera/screenshot upload, both languages, error cases, and screen-reader/voice behavior on both parents' actual phones. Open the deployed URL in Safari and use Share → Add to Home Screen (Open as Web App if shown). On Android use Chrome's install/add to home screen option where available.
4. Install the app first and provision each device once. From the check page, tap Set up this device and enter the family code yourself (or provision using a private setup URL). The password field never appears in ordinary checks. Test with non-sensitive synthetic messages first. Do not trust a low-risk result as proof of authenticity.

## Safety and privacy
- App parses text and compressed JPEG uploads in memory; the backend does not fetch submitted links, decode QR codes, or persist submissions.
- OpenAI receives selected content in live checks. store:false requests no stored response objects; provider abuse-monitoring/data retention may still apply. Review current API data controls: https://developers.openai.com/api/docs/guides/your-data
- Screen images for sensitive details before adding them. The app warns users to redact; it does not automatically redact images.
- Structured model output uses four risk categories. Server supplies fixed, conservative next steps, strips many URL/number patterns, and treats input as untrusted. Model output is not independently verified; no phishing-reputation service is connected yet.
- Share only results explicitly selected by the user. Output may still contain sensitive information; review before sharing.
- The offline shell and emergency guide work after first successful cache; live assessments require internet. Error state never fabricates a result.
- Official resources: https://www.scamwatch.gov.au/report-a-scam and https://www.scamwatch.gov.au/stop-check-protect/in-your-language-scam-information/simplified-chinese

## Next steps
1. Configure and live-test API with synthetic scam and legitimate examples.
2. Add trusted domain/reputation verification and validate against a bilingual test set.
3. Add accessible manual image redaction, robust authentication and abuse quotas.
4. Optional family review dashboard and opt-in alerts.
5. Test with parents and simplify interactions before any broader rollout.

## Estimate (USD)
Vercel Hobby personal use $0/mo within quotas; OpenAI gpt-6.1-terra $1/million input tokens and $5/million output tokens at standard rates. Illustrative 3,000 input and 700 output tokens/check ~ $0.0065/check, 100 checks ~$0.65, 1,000 checks ~$6.50. Actual image and reasoning tokens vary. Optional custom domain varies by registrar/TLD (~$10–25/year), no database needed currently. Supabase Free later if necessary, Pro from $25/mo. Vercel Pro $20/mo for expanded/commercial hosting, usage may add costs. No paid plan purchased.

Pricing links: https://vercel.com/pricing ; https://supabase.com/pricing ; https://developers.openai.com/api/docs/models/gpt-6.1-terra

## Troubleshooting 503
Runtime logs report only whether the API key and family code are present and whether the code meets minimum length. No actual credentials or message contents are logged. If OpenAI fails later, the logs include HTTP status or exception type, not sensitive response bodies.

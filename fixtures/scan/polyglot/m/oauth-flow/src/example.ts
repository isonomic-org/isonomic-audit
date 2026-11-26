const redirect_uri = req.query.redirect_uri;
params.append("redirect_uri", url);
body.set("grant_type", "authorization_code");
const grantType = "authorization_code";
params.set("code_verifier", verifier);
const code_challenge = sha256(code_verifier);
const u = "https://idp/cb?state=" + s + "&redirect=" + r;
// redirect handler with state= param parsing
const url = "https://app/cb?code=" + c;
if (qs.includes("&code=")) handle();
// access_token in redirect URL
// access_token returned via callback URL token=
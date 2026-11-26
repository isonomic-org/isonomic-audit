const re = new RegExp("https?://.+\\.example\\.com");
if (re.test(url)) ok();
if (/^https?:\/\/.+\.trusted\.com/.test(url)) ok();
const ok = /https?:.+\.example\.com/.test(url);
const re = /https?:.*\.foo\.com/;
if (re.test(url)) good();
const u = new URL(req.query.target);
const u = new URL(params.url);
const u = new URL(body.callbackUrl);
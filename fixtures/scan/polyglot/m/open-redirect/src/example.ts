redirect(req.body.next);
redirect(query.target);
redirect(`${origin}/${req.body.path}`);
res.redirect(req.body.url);
res.redirect(params.next);
headers: { Location: req.body.next }
window.location = params.next;
const u = returnUrl;
const r = redirectUrl;
const x = returnTo;
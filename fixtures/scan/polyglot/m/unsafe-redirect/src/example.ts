redirect(req.body.next);
redirect(query.target);
redirect(searchParams.get("u"));
redirect(params.next);
redirect(`/${req.body.path}`);
NextResponse.redirect(new URL(target, base));
// x-app-redirect-uri header
redirect(target);
// returnUrl from query
redirect(target);
// returnTo param
redirect(t);
// redirectUrl from body
redirect(t);
// redirect.uri from header
redirect(t);
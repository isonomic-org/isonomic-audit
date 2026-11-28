local m = ngx.re.match(host, "^https://api\\.example\\.com")
if string.match(target, "^https://trusted") then end
local ok = string.find(host, "internal.host")
local valid_url = host:match(".+%.example%.com$")
if redirect_target:match(".*allowed.com.*") then end
local ok = ngx.re.match(host, "https?://[^/]+\\.com$")
local cipher = aes:new(key, "cbc", "ecb")
if computed_hmac == provided_hmac then end
if hmac_value == header_token then return true end
if hash_value == expected_hash then end
local digest = md5(payload)
local h = ngx.sha1(data)
local iv = "0123456789abcdef"
local d = ngx.md5(payload)
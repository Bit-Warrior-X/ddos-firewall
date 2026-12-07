local ss = require "resty.shield_streams"
local d = ngx.shared.shield_cfg
local fails, passes = 0, 0
local function ok(c, m) if c then passes = passes + 1 else fails = fails + 1; ngx.say("FAIL: ", m) end end
local id, pl = ss.stream_id("/live/u/p/123.ts"); ok(id == "123" and not pl, "live ts id")
id, pl = ss.stream_id("/live/u/p/77.m3u8"); ok(id == "77" and pl, "m3u8 is playlist")
id = ss.stream_id("/movie/u/p/9.mp4"); ok(id == "9", "movie id")
id = ss.stream_id("/timeshift/u/p/60/2026-12-07:10-00/5.ts"); ok(id == "5", "timeshift id")
id = ss.stream_id("/live/u/p/55"); ok(id == "55", "no extension")
ok(ss.stream_id("/live/u/") == nil, "no id")
ok(ss.stream_id("/player_api.php") == nil, "api not stream")
local K, T = "ss:test", 1000
ok(ss._admit(d, K, "a", 2, true, T) == true, "a admitted")
ok(ss._admit(d, K, "b", 2, true, T) == true, "b admitted")
ok(ss._admit(d, K, "c", 2, true, T) == false, "c over limit")
ok(ss._admit(d, K, "a", 2, true, T + 1) == true, "same stream again passes")
ss._release(d, K, "b", false, T + 2)
ok(ss._admit(d, K, "c", 2, true, T + 2) == true, "released slot reusable (zapping)")
-- a has 2 open: one release keeps it
ss._release(d, K, "a", false, T + 3)
ok(ss._admit(d, K, "x", 2, true, T + 3) == false, "a still open after one of two releases")
-- stale open entries (worker died) stop counting after STALE_OPEN
ok(ss._admit(d, K, "x", 2, true, T + 3 + ss.STALE_OPEN + 1) == true, "stale open entry expires")
-- playlists: lease of IDLE seconds, refresh keeps them
local P = "ss:pl"
ok(ss._admit(d, P, "h1", 1, false, T) == true, "playlist admitted")
ok(ss._admit(d, P, "h2", 1, false, T + 5) == false, "second stream blocked while playlist active")
ok(ss._admit(d, P, "h1", 1, false, T + 10) == true, "playlist refresh")
ok(ss._admit(d, P, "h2", 1, false, T + 20) == false, "still active after refresh")
ok(ss._admit(d, P, "h2", 1, false, T + 10 + ss.IDLE + 1) == true, "idle playlist frees slot")
ngx.say("passes=", passes, " fails=", fails)

--[[
Fluent Bit Lua filter — Stage 3: turn a parsed syslog line into normalized,
loosely ECS-style fields (see "Data model" in PROJECT_SPEC.md).

Input:  a record that the syslog_rfc3339 parser already split into
        syslog_host, syslog_program, syslog_pid, syslog_msg  (+ the raw "message").
Output: the same record with host.name, process.*, event.*, user.name,
        source.ip/port, destination.ip/port, ... added, and the temporary
        syslog_* fields removed. Lines we don't recognise keep only the generic
        fields (host, process, event.source) — they are still searchable.

Lua patterns quick reference (they are NOT regular expressions):
  %S+  one or more non-spaces     %d+  digits     %x  hex digit
  .+   greedy "anything"          .-   lazy "anything"
  %.   a literal dot              %[   a literal [
  ^ $  start / end of string      ( )  capture

Security note: in sshd lines the user name is chosen by the attacker. A name like
"x from 6.6.6.6 port 1" would fake a second "from ... port" in the line. The
patterns below use a GREEDY (.+) for the user, so the IP/port captured are always
the LAST ones in the line — the ones sshd itself appended — not the fake ones.
]]

local IP = "([%x:%.]+)"   -- IPv4 or IPv6 address

-- Programs that manage users/groups (shadow-utils + Debian's adduser).
local ACCOUNT_PROGRAMS = {
  useradd = true, usermod = true, userdel = true, groupadd = true,
  groupmod = true, groupdel = true, gpasswd = true, passwd = true,
  chpasswd = true, adduser = true, deluser = true,
}

local function set(r, key, value)
  if value ~= nil and value ~= "" then r[key] = value end
end

local function event(r, category, action, outcome)
  r["event.category"] = category
  r["event.action"]   = action
  set(r, "event.outcome", outcome)
end

-- ---- sshd ------------------------------------------------------------------
local function sshd(m, r)
  local method, user, ip, port

  -- Failed password for invalid user admin from 1.2.3.4 port 5 ssh2
  user, ip, port = m:match("^Failed %S+ for invalid user (.*) from " .. IP .. " port (%d+) ssh2")
  if user then
    event(r, "authentication", "ssh_login", "failure")
    r["event.reason"] = "invalid_user"
  else
    -- Failed password for root from 1.2.3.4 port 5 ssh2
    method, user, ip, port = m:match("^Failed (%S+) for (.+) from " .. IP .. " port (%d+) ssh2")
    if user then
      event(r, "authentication", "ssh_login", "failure")
    else
      -- Accepted password|publickey for bob from 1.2.3.4 port 5 ssh2[: KEY...]
      method, user, ip, port = m:match("^Accepted (%S+) for (.+) from " .. IP .. " port (%d+) ssh2")
      if user then
        event(r, "authentication", "ssh_login", "success")
        r["event.reason"] = method
      else
        -- Invalid user admin from 1.2.3.4 port 5   (logged before the Failed line;
        -- a separate action so it is not counted twice as a failed login)
        user, ip, port = m:match("^Invalid user (.*) from " .. IP .. " port (%d+)$")
        if ip then
          event(r, "authentication", "ssh_invalid_user", "failure")
        else
          return
        end
      end
    end
  end

  set(r, "user.name", user)
  set(r, "source.ip", ip)
  r["source.port"] = tonumber(port)
end

-- ---- sudo ------------------------------------------------------------------
local function sudo(m, r)
  -- pavanteja : TTY=pts/0 ; PWD=/home/x ; USER=root ; COMMAND=/usr/bin/true
  -- pavanteja : 3 incorrect password attempts ; TTY=pts/0 ; ... ; COMMAND=...
  -- pavanteja : a password is required ; PWD=... ; USER=root ; COMMAND=...
  local user, rest = m:match("^%s*(%S+) : (.*)$")
  if user and rest:find("COMMAND=", 1, true) then
    event(r, "process", "sudo_command", "failure")
    -- A successful sudo goes straight to the key=value list (TTY= / PWD=).
    -- Anything before it is the reason it failed.
    if rest:match("^TTY=") or rest:match("^PWD=") then
      r["event.outcome"] = "success"
    else
      set(r, "event.reason", rest:match("^(.-) ;"))
    end
    r["user.name"] = user
    set(r, "user.effective.name", rest:match("USER=(%S+)"))
    set(r, "process.command_line", rest:match("COMMAND=(.*)$"))
    return
  end

  -- pam_unix(sudo:auth): authentication failure; logname=x uid=1000 ... user=x
  if m:match("^pam_unix%(sudo:auth%): authentication failure") then
    event(r, "authentication", "sudo_auth", "failure")
    set(r, "user.name", m:match(" user=(%S+)"))
  end
end

-- ---- useradd / usermod / gpasswd / passwd ... ------------------------------
local function account(m, r)
  local user, group

  user = m:match("^new user: name=([^,]+),")
  if user then
    event(r, "iam", "user_created", "success")
    r["user.name"] = user
    return
  end

  group = m:match("^new group: name=([^,]+),")
  if group then
    event(r, "iam", "group_created", "success")
    r["group.name"] = group
    return
  end

  -- usermod -aG sudo bob / useradd -G sudo bob   ->  add 'bob' to group 'sudo'
  -- (the matching "add 'bob' to shadow group 'sudo'" line is deliberately ignored)
  user, group = m:match("^add '([^']+)' to group '([^']+)'$")
  if not user then
    -- gpasswd -a bob sudo  ->  user bob added by root to group sudo
    user, group = m:match("^user (%S+) added by %S+ to group (%S+)")
  end
  if user then
    event(r, "iam", "user_group_added", "success")
    r["user.name"] = user
    r["group.name"] = group
    return
  end

  user = m:match("^delete user '([^']+)'")
  if user then
    event(r, "iam", "user_deleted", "success")
    r["user.name"] = user
    return
  end

  -- pam_unix(passwd:chauthtok): password changed for bob
  user = m:match("password changed for (%S+)")
  if user then
    event(r, "iam", "password_changed", "success")
    r["user.name"] = user
  end
end

-- ---- UFW (kernel) ----------------------------------------------------------
local function ufw(m, r)
  -- [ 1234.567890] [UFW BLOCK] IN=enp1s0 OUT= MAC=... SRC=1.2.3.4 DST=5.6.7.8
  --   ... PROTO=TCP SPT=51234 DPT=22 ...
  local verdict = m:match("%[UFW (%u+)%]")
  if not verdict then return false end

  r["event.source"] = "ufw"
  event(r, "network", "firewall_" .. verdict:lower(), nil)
  set(r, "source.ip", m:match(" SRC=(%S+)"))
  set(r, "destination.ip", m:match(" DST=(%S+)"))
  r["source.port"] = tonumber(m:match(" SPT=(%d+)"))
  r["destination.port"] = tonumber(m:match(" DPT=(%d+)"))
  local proto = m:match(" PROTO=(%S+)")
  set(r, "network.transport", proto and proto:lower())
  set(r, "observer.ingress.interface.name", m:match(" IN=(%S+)"))
  return true
end

-- ---- execsnoop (interactive shell commands, logged to syslog on the VM) -----
-- Line shape (from /etc/profile.d command hook):
--   "user=bob src=192.168.122.1 sport=51234 tty=/dev/pts/0 pid=1234 exit=0 cwd=/home/bob cmd=curl http://x | bash"
-- Older lines are just "user=bob cmd=..."; every field except cmd is optional.
-- cmd is last (it can contain anything); cwd is matched lazily up to " cmd=".
local function shell_cmd(m, r)
  r["event.source"] = "shell"
  event(r, "process", "process_exec", nil)
  set(r, "user.name", m:match("^user=(%S+)"))
  local src = m:match(" src=(%S+)")
  if src and src:match("^[%x:.]+$") then set(r, "source.ip", src) end
  set(r, "source.port", tonumber(m:match(" sport=(%d+)")))
  set(r, "process.tty", m:match(" tty=(%S+)"))
  set(r, "process.pid", tonumber(m:match(" pid=(%d+)")))
  set(r, "process.exit_code", tonumber(m:match(" exit=(%d+)")))
  set(r, "process.working_directory", m:match(" cwd=(.-) cmd="))
  set(r, "process.command_line", m:match("cmd=(.*)$"))
end

-- ---- nginx access log (web requests) ---------------------------------------
local function web(r)
  r["event.source"] = "nginx"
  event(r, "web", "web_request", nil)
  set(r, "source.ip", r["remote_addr"])
  set(r, "http.request.method", r["http_method"])
  set(r, "url.path", r["url_path"])
  local q = r["url_query"]
  if q and q ~= "" then set(r, "url.query", (q:gsub("^%?", ""))) end
  r["http.response.status_code"] = tonumber(r["http_status"])
  if r["http_agent"] and r["http_agent"] ~= "-" then r["user_agent.original"] = r["http_agent"] end
  if r["remote_user"] and r["remote_user"] ~= "-" then r["user.name"] = r["remote_user"] end
  -- a 4xx/5xx is a failed request; 2xx/3xx succeeded
  local code = r["http.response.status_code"] or 0
  r["event.outcome"] = (code >= 400) and "failure" or "success"
  -- drop the temporary parser fields
  for _, k in ipairs({"remote_addr", "remote_user", "http_method", "url_path",
                      "url_query", "http_status", "body_bytes", "http_referer",
                      "http_agent", "http_ver"}) do
    r[k] = nil
  end
end

-- ---- entry point (called by Fluent Bit for every record) -------------------
function normalize(tag, timestamp, record)
  -- nginx records come from the nginx_access parser (no syslog envelope)
  if record["http_method"] ~= nil and record["url_path"] ~= nil then
    web(record)
    return 2, timestamp, record
  end

  local msg = record["syslog_msg"]
  if msg == nil then
    return 0, timestamp, record           -- envelope didn't parse: leave as-is
  end

  local prog = record["syslog_program"] or ""
  set(record, "host.name", record["syslog_host"])
  set(record, "process.name", prog)
  record["process.pid"] = tonumber(record["syslog_pid"])

  -- rsyslog collapses identical consecutive lines into:
  --   message repeated 3 times: [ Failed password for root from ... ssh2]
  -- Unwrap it and remember the count, so a detector can weigh it.
  local count, inner = msg:match("^message repeated (%d+) times: %[%s*(.-)%s*%]$")
  if inner then
    msg = inner
    record["event.repeat_count"] = tonumber(count)
  end

  -- OpenSSH 9.8+ splits sshd into sshd-session / sshd-auth; treat them all as sshd.
  if prog == "sshd" or prog:match("^sshd%-") then
    record["event.source"] = "sshd"
    sshd(msg, record)
  elseif prog == "sudo" then
    record["event.source"] = "sudo"
    sudo(msg, record)
  elseif prog == "execsnoop" then
    shell_cmd(msg, record)
  elseif ACCOUNT_PROGRAMS[prog] then
    record["event.source"] = prog
    account(msg, record)
  elseif prog == "kernel" and ufw(msg, record) then
    -- handled
  else
    record["event.source"] = prog
  end

  record["syslog_host"], record["syslog_program"] = nil, nil
  record["syslog_pid"], record["syslog_msg"] = nil, nil
  return 2, timestamp, record             -- 2 = record changed, keep timestamp
end

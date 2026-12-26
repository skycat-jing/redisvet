# redisvet

Static review of `redis.conf` and Redis ACL files. It reads the files without
connecting to a server and points at the settings and ACL users that leave a
Redis instance open: a `bind` on every interface, no password, the `default`
user on with `nopass`, a user with `~*` / `&*` / `+@all`, plaintext ACL
passwords, dangerous commands, `protected-mode no`, `enable-debug-command yes`
and a few more.

Standard library only.

## What it looks for

| Rule id | Severity | Meaning |
| --- | --- | --- |
| `bind-all` | high | `bind` includes `0.0.0.0`, `::` or `*`. |
| `unauth-default` | high | No `requirepass`, no `aclfile`, and no `user default` line. |
| `acl-default-nopass` | high | The `default` user is enabled with `nopass`. |
| `acl-nopass-user` | high | Another enabled user has `nopass`. |
| `protected-mode-no` | medium | `protected-mode no` removes the safety net for passwordless instances. |
| `requirepass-weak` | medium | `requirepass` is shorter than 16 characters or a common word. |
| `enable-debug-command` | medium | `enable-debug-command yes` lets remote clients crash the server with DEBUG. |
| `enable-module-command` | medium | `enable-module-command yes` lets remote clients load native code. |
| `replica-read-only-no` | medium | `replica-read-only no` lets clients write to a replica. |
| `unixsocketperm-world` | medium | `unixsocketperm` grants other bits (e.g. 777, 664). |
| `acl-allkeys` | medium | A user has `~*` or `allkeys`. |
| `acl-allchannels` | medium | A user has `&*` or `allchannels`. |
| `acl-allcommands` | medium | A user has `+@all` or `allcommands`. |
| `acl-plaintext-password` | medium | A user password is stored as `>plaintext` instead of a `#hash`. |
| `acl-dangerous-command` | medium | A user is allowed `+@dangerous` or a dangerous command such as `+config`, `+flushall`, `+debug`. A narrow subcommand like `+config|get` is not reported. |
| `logfile-empty` | low | `logfile` is empty or missing. |
| `acl-password-short` | low | A plaintext ACL password is shorter than 16 characters. |
| `acl-duplicate-user` | low | The same user name is defined again; the later line replaces the earlier one. |

## Install

```console
$ pip install .
```

or run it straight from the source tree:

```console
$ PYTHONPATH=src python3 -m redisvet --help
```

## Usage

```console
$ redisvet /etc/redis/redis.conf
$ redisvet /etc/redis/redis.conf /etc/redis/users.acl
$ redisvet examples/
$ redisvet redis.conf --format json
$ redisvet redis.conf --fail-on medium
```

Files are classified by name: `*.acl` is read as an ACL file (`user` lines
only); `*.conf` and `redis.conf` are read as `redis.conf`, which includes any
`user` lines they contain. A directory is scanned for those names.

Options:

- `--format text|json` - default `text`.
- `--fail-on low|medium|high|never` - lowest severity that makes the exit code 1.
  Default `high`.
- `--list-rules` - print every rule id with its severity and exit.

Exit codes: `0` clean or below threshold, `1` a finding at or above the
threshold, `2` no readable file or a line that could not be parsed.

## Example

`examples/redis.conf`:

```ini
# redis.conf example with the usual problems
bind 0.0.0.0
port 6379
protected-mode no
# no requirepass at all
logfile ""
replica-read-only no
unixsocketperm 777
enable-debug-command yes

# ACL users
user default on nopass ~* &* +@all
user app on >app-dummy-password ~* &* +@all
user readonly on #fc04565c4ef1dbf8c81305a9f387d9ef2bb3cfe8b637498c47bab5f10e8b49f5 ~app:* +get +set
user admin on #8320662be9854ec92da995be471c3a7ae8a092fc919a8806dfa861ba8ee44889 ~* +@all
user admin on #8320662be9854ec92da995be471c3a7ae8a092fc919a8806dfa861ba8ee44889 ~app:* +get
user worker on >short1 ~jobs:* +@read +@write +config +flushall
```

```console
$ PYTHONPATH=src python3 -m redisvet examples/redis.conf examples/clean_redis.conf --fail-on never
```

```
HIGH redis.conf:2                 bind-all
       bind includes an all-address value, so Redis listens on every interface
       subject: 0.0.0.0
HIGH redis.conf:12                acl-default-nopass
       the default user is on and accepts any password (nopass)
       subject: user default
MED  redis.conf:4                 protected-mode-no
       protected-mode no removes the safety net that refuses remote connections when no password is set
MED  redis.conf:7                 replica-read-only-no
       replica-read-only no lets clients write to the replica directly
MED  redis.conf:8                 unixsocketperm-world
       unixsocketperm 777 lets any local user connect to the socket
MED  redis.conf:9                 enable-debug-command
       enable-debug-command yes lets remote clients use DEBUG, which can crash the server
MED  redis.conf:12                acl-allchannels
       the user can use every pub/sub channel (&*); limit channels to what the app needs
       subject: user default
MED  redis.conf:12                acl-allcommands
       the user has every command (+@all); grant only the command categories it needs
       subject: user default
MED  redis.conf:12                acl-allkeys
       the user can read and write every key (~*); limit keys to the prefixes the app uses
       subject: user default
MED  redis.conf:13                acl-allchannels
       the user can use every pub/sub channel (&*); limit channels to what the app needs
       subject: user app
MED  redis.conf:13                acl-allcommands
       the user has every command (+@all); grant only the command categories it needs
       subject: user app
MED  redis.conf:13                acl-allkeys
       the user can read and write every key (~*); limit keys to the prefixes the app uses
       subject: user app
MED  redis.conf:13                acl-plaintext-password
       the password is stored in clear text in the file; use a SHA-256 hash (#...) instead
       subject: user app
MED  redis.conf:15                acl-allcommands
       the user has every command (+@all); grant only the command categories it needs
       subject: user admin
MED  redis.conf:15                acl-allkeys
       the user can read and write every key (~*); limit keys to the prefixes the app uses
       subject: user admin
MED  redis.conf:17                acl-dangerous-command
       the user is allowed dangerous commands: +config, +flushall
       subject: user worker
MED  redis.conf:17                acl-plaintext-password
       the password is stored in clear text in the file; use a SHA-256 hash (#...) instead
       subject: user worker
LOW  redis.conf:6                 logfile-empty
       logfile is empty, so Redis logs go to stdout and are lost when started as a daemon
LOW  redis.conf:16                acl-duplicate-user
       user admin is defined again on line 15; the later definition replaces the earlier one
       subject: user admin
LOW  redis.conf:17                acl-password-short
       the password is shorter than 16 characters
       subject: user worker

summary: 2 high, 15 medium, 3 low in 2 file(s)
```

`examples/clean_redis.conf` produces:

```console
$ PYTHONPATH=src python3 -m redisvet examples/clean_redis.conf
redisvet: no findings in 1 file(s)
```

## Notes

- Redis keeps the last value given for a setting, so `protected-mode`,
  `requirepass` and `bind` are judged by their last occurrence.
- `#` starts a comment only at the start of a line in `redis.conf` (Redis
  reads arguments with `sdssplitargs`), so `save 900 1 # note` is four
  arguments and `#` is not treated as a comment. A password hash that starts
  with `#` is therefore read correctly as a password.
- ACL passwords written as `>secret` are flagged as plaintext. Use
  `redis-cli ACL SETUSER user #<sha256>` style hashes (`#` plus 64 hex) in the
  file.
- No connection is opened and no password is ever checked against a server;
  only the text of the files is inspected. The password value itself is never
  printed in the output.

## Tests

```console
$ PYTHONPATH=src python3 -m unittest discover -s tests
```

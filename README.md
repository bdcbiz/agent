# Agent

## Installation

```
mkdir agent && cd agent
git clone https://github.com/frappe/agent repo
virtualenv env
source env/bin/activate
pip install -e ./repo
cp repo/redis.conf .
cp repo/Procfile .
```

## Running

```
honcho start
```

## Guarded app image verification

Set `guarded_app_copy_timeout_seconds` in the Agent's `config.json` to limit
each of the two `docker cp` operations used to prove the app tree. The default
is 1500 seconds per copy. The setting accepts integers from 1 to 1800 seconds.
A timed-out copy or invalid setting refuses the guarded update. The RQ job
timeout still applies to the entire job.

## CLI

Agent has a CLI
([ref](https://github.com/frappe/agent/blob/master/agent/cli.py)). You can
access this by activating the env:

```bash
# Path to your agent's Python env might be different
source ./agent/env/bin/activate

agent --help
```

Once you have activated the env, you can access the iPython console:

```bash
agent console
```

This should have the server object instantiated if it was able to find the
`config.json` file. If not you can specify the path (check `agent console --help`).

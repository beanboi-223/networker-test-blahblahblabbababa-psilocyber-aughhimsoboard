# Psilocyber (but not mod_lua and standalone networker)

Hi, I told DeepSeek to make an open-source version of my web-proxy's networker. This is what is spat out, I don't care what you use it for, but it has to work with the license (Apache 2.0).

Have fun I guess.

In the Portable client set **base** = this server's URL, **proxy token** = `PROXY_TOKEN`, **usage token** = `USAGE_TOKEN`.

## Env vars

| Var | Default | Meaning |
|---|---|---|
| `PROXY_TOKEN` | *(empty = any)* | token segment for proxy URLs — set in production |
| `USAGE_TOKEN` | *(empty = any)* | token segment for the usage endpoint — set in production |
| `WEEKLY_LIMIT_BYTES` | `1073741824` | weekly allowance (bytes) |
| `HOST` / `PORT` | `127.0.0.1` / `8000` | dev server bind (ignored under gunicorn) |
| `BUCKET_URL` *(secret)* | *(unset = in-memory)* | persistent metering bucket: `s3://bucket/prefix`, `gs://bucket/prefix`, `hf://buckets/<ns>/<bucket>/<prefix>`, or `file:///path` |
| `AWS_ACCESS_KEY_ID` / `AWS_SECRET_ACCESS_KEY` *(secrets)* | | credentials for `s3://` (and HF's `HFAK…` S3 credentials) |
| `AWS_REGION` | `us-east-1` | S3 signing region (HF gateway is always `us-east-1`) |
| `BUCKET_ENDPOINT` | `https://s3.amazonaws.com` | custom S3 endpoint (R2/MinIO/…) |
| `GOOGLE_ACCESS_TOKEN` *(secret)* | | OAuth bearer token for `gs://` buckets |

Metering persists as a single `metering.json` object in the bucket (loaded at
startup, saved throttled + on shutdown), so usage is continuous across restarts
and deploys. Weekly rollover still resets weekly bytes; `all_time` never resets.

## Run

```sh
pip install -r requirements.txt
python app.py                      # dev server on 127.0.0.1:8000
# or: flask --app app run
gunicorn app:app -b 0.0.0.0:8000   # production (Linux/macOS; Procfile included)
```

## Smoke test

```sh
export PROXY_TOKEN=testproxy USAGE_TOKEN=testusage
python app.py &

curl -s localhost:8000/health                 # {"status":"ok"}
curl -s localhost:8000/psilocyber/m/testusage # usage JSON (bytes: 0)
B64=$(printf https://example.com | base64 | tr '+/' '-_' | tr -d '='); \
  curl -s -c cookies.txt "localhost:8000/psilocyber/m/testproxy/$B64/" | head -c 200
curl -s -b cookies.txt localhost:8000/psilocyber/m/testusage   # bytes > 0 now
curl -s -o /dev/null -w '%{http_code}\n' localhost:8000/psilocyber/m/wrong
```

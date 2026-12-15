# Deploying orihsus Behind nginx

orihsus is an internal HTTP service. It binds to `127.0.0.1:8080`; nginx is the only public listener and owns TLS, HTTP/2, public rate limiting, and the access logs used by fail2ban.

## 1. Create the service account and directories

```bash
sudo useradd --system --home /var/lib/orihsus --shell /usr/sbin/nologin orihsus
sudo install -d -o root -g orihsus -m 0750 /etc/orihsus
sudo install -d -o orihsus -g orihsus -m 0750 /var/log/orihsus
sudo install -d -o orihsus -g orihsus -m 0750 /var/lib/orihsus
```

## 2. Install the binary and configuration

```bash
build_dir=$(mktemp -d /tmp/orihsus-target.XXXXXX)
CARGO_TARGET_DIR="$build_dir" cargo build --release
sudo install -o root -g root -m 0755 "$build_dir/release/orihsus" /usr/local/bin/orihsus
rm -rf -- "$build_dir"
sudo install -o orihsus -g orihsus -m 0600 config.example.yaml /etc/orihsus/config.yaml
sudo install -o root -g root -m 0644 deploy/orihsus.logrotate /etc/logrotate.d/orihsus
sudo chown orihsus:orihsus /etc/orihsus/config.yaml
sudo chmod 600 /etc/orihsus/config.yaml
```

Replace every placeholder secret. The config must remain a regular, non-symlink file owned by `orihsus` with mode `0600`; the service validates owner/type/mode on the same open descriptor it reads. The listener defaults to loopback port 8080. To change it, use separate scalar values such as `listen: { host: "127.0.0.1", port: 8081 }`; validation rejects non-loopback hosts. Do not configure an upstream URL: orihsus fixes it to `https://opencode.ai/zen/go/` and rejects `upstream`/`base_url` fields.

## 3. Install the systemd service

```bash
sudo install -o root -g root -m 0644 deploy/orihsus.service /etc/systemd/system/orihsus.service
sudo systemctl daemon-reload
sudo systemctl enable --now orihsus
sudo systemctl status orihsus
```

The unit runs without root or capabilities. It grants write access to `/var/log/orihsus` for audit and usage-history logs and to `/var/lib/orihsus` for the SQLite session bindings. `TimeoutStopSec=45` covers the ≤30s connection drain, 5s audit flush, and scheduling margin.

Verify the private HTTP listener locally:

```bash
curl http://127.0.0.1:8080/healthz
curl http://127.0.0.1:8080/readyz
```

Do not expose port 8080 through a firewall, container port mapping, or public interface.

## 4. Reverse proxy recommendation

nginx is the recommended and supported public edge. A single mature edge layer handles certificate issuance/renewal, TLS policy, HTTP/2, request limiting, client-IP logging, and fail2ban integration, while orihsus remains focused on authentication, key rotation, bounded admission, upstream retries, streaming, and audit records. This separation reduces the application's attack surface and gives every public service a consistent operational control point.

Direct public HTTPS from orihsus is not recommended or supported. Embedding certificate loading and renewal in the application complicates ownership, reloads, expiry monitoring, and incident response. It also fragments authentication-failure logs, preventing fail2ban and edge policy from using one authoritative access log. An nginx boundary adds a well-tested layer before the application and allows public connection/TLS abuse to be rejected without consuming orihsus resources.

### nginx configuration

Define the shared request-rate zone in the nginx `http` context, for example `/etc/nginx/conf.d/orihsus-rate-limit.conf`:

```nginx
limit_req_zone $binary_remote_addr zone=orihsus_per_ip:10m rate=10r/s;
```

Create a server such as `/etc/nginx/sites-available/orihsus`:

```nginx
server {
    listen 80;
    server_name api.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    http2 on;
    server_name api.example.com;

    ssl_certificate     /etc/letsencrypt/live/api.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/api.example.com/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;

    access_log /var/log/nginx/orihsus-access.log;
    error_log  /var/log/nginx/orihsus-error.log warn;

    client_max_body_size 10m;
    limit_req zone=orihsus_per_ip burst=20 nodelay;
    limit_req_status 429;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header Authorization $http_authorization;
        proxy_set_header X-Request-Id $request_id;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header Connection "";

        # Preserve incremental OpenAI/SSE delivery.
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_cache off;
        proxy_read_timeout 1h;
        proxy_send_timeout 60s;
    }
}
```

Validate and reload:

```bash
sudo ln -s /etc/nginx/sites-available/orihsus /etc/nginx/sites-enabled/orihsus
sudo nginx -t
sudo systemctl reload nginx
```

Adjust `client_max_body_size` together with orihsus `limits.max_body_bytes` (an integer number of bytes). Keep buffering disabled for SSE. If the installed nginx predates the `http2 on;` directive, use its supported `listen 443 ssl http2;` syntax instead.

### fail2ban for repeated 401 responses

The nginx access log is the authoritative public-client log because nginx sees the real peer address. Configure fail2ban to match repeated `401` responses in `/var/log/nginx/orihsus-access.log`; do not use the loopback peer observed by orihsus. A minimal filter is:

```ini
# /etc/fail2ban/filter.d/nginx-orihsus-auth.conf
[Definition]
failregex = ^<HOST> .* "(?:GET|POST) .*" 401 .*$
ignoreregex =
```

```ini
# /etc/fail2ban/jail.d/nginx-orihsus-auth.local
[nginx-orihsus-auth]
enabled = true
filter = nginx-orihsus-auth
logpath = /var/log/nginx/orihsus-access.log
findtime = 10m
maxretry = 10
bantime = 1h
```

Confirm the filter against the actual configured nginx log format with `fail2ban-regex` before enabling it. Exclude trusted monitoring addresses where appropriate.

## 5. Client configuration

Point OpenAI-compatible clients at `https://api.example.com/v1` and give each identity its own configured gateway key via `Authorization: Bearer <token>` (`x-api-key` is also accepted for `/v1/messages`). Clients trust the public nginx certificate; orihsus has no certificate or private-key configuration.

## 6. Logs and rotation

Use `journalctl -u orihsus -f` for process diagnostics and nginx logs for public connection/authentication policy. orihsus audit records are JSONL at the configured path and contain bounded OpenCode session/project/request IDs, final downstream outcome, and up to two per-attempt activity summaries and key fingerprints, never raw credentials or bodies. Correlation fields longer than 256 bytes are omitted.

The installed `deploy/orihsus.logrotate` policy is the audit capacity and retention boundary: it rotates daily or at 100 MiB, retains 14 compressed generations, creates mode-`0600` files, and signals orihsus to reopen the path. Health and readiness probes are intentionally excluded from audit records. For a manual rotation, signal orihsus after moving the file:

```bash
sudo systemctl kill -s HUP orihsus
```

Successful five-minute usage polls are also recorded under `/var/log/orihsus/usage` by default. Each UTC day has one append-only `YYYY-MM-DD.jsonl` file; these files are deliberately outside the audit logrotate policy and are never merged or rotated by the process. Every line contains a timestamp, a 12-hex SHA-256 key fingerprint, and the rolling/weekly/monthly status, percent, and reset time. It never contains a raw key. Configure another directory with top-level `usage_history_dir`; ensure the `orihsus` user can create and append files there and extend the systemd `ReadWritePaths` sandbox if it is outside `/var/log/orihsus`.

Durable client-session affinity uses an embedded SQLite database at `session_routing.state_path` (default `/var/lib/orihsus/session-bindings.sqlite3`). The unit creates `/var/lib/orihsus` through `StateDirectory=orihsus`, sets it mode `0700`, and keeps it writable under `ProtectSystem=strict`. The database stores only full SHA-256 session hashes and key fingerprints. Back it up with the service stopped, or use SQLite's online backup tooling; do not copy only the main file while WAL mode is active. Startup fails explicitly if the path cannot be opened or created.

First deployment starts with an empty affinity database; there is no historical audit or usage backfill, and only requests carrying a real client `x-opencode-session` create bindings. Legacy requests without that header never do. Until the first successful usage poll, new-session FEFO has no monthly observations and falls back to fill-first order, while soft-threshold admission is not yet populated. If the deployment depends on only one eligible key, wait for the first poll and verify `GET /v1/status` shows the expected usage/health before admitting traffic.

Usage-history writes use a bounded background queue. A full queue, unwritable directory, or file error drops history without delaying the usage request or its cooldown decision; monitor the static warning in the journal. Choose retention according to capacity-planning needs. To aggregate a UTC date range by fingerprint:

```bash
node tools/usage-summary.mjs --dir /var/log/orihsus/usage --days 30
```

## 7. Reload and restart boundaries

The gateway key set, upstream key set, and model list are hot-reloadable. Listener/server settings, capacity, key-failure handling, audit, usage-poll scheduling, `usage_history_dir`, and `session_routing` require an orihsus restart. The upstream origin and API-path allowlist are compiled in. nginx certificates and edge policy are reloaded independently with `nginx -t && systemctl reload nginx`.

## 8. Resource discipline

- Ensure `LimitNOFILE` exceeds the orihsus connection cap plus upstream/audit descriptors.
- Monitor both nginx public connection/rate-limit metrics and orihsus admission, latency, RSS, descriptors, audit warnings, and restart counts.
- Long SSE responses retain admission permits until completion or cancellation and are additionally capped at one quarter of `limits.max_concurrency` (at least one).
- Size `limits.max_inflight_body_bytes` for the combined payloads held during uploads and upstream attempts. Fixed-length requests wait for their exact size within the body-read deadline. Unknown-length requests reserve each chunk before buffering it and return HTTP 503 with `Retry-After` if it does not fit. The budget excludes allocator overhead and response streams.

## 9. Upgrade and rollback

Stop orihsus, replace the binary, start it, then verify private health/readiness and one authenticated request through nginx. Keep nginx configuration stable during an application rollback unless the public contract also changed.

<div align="center">

# Honeypot Dashboard

This is an SSH honeypot disguised as a badly configured Solana validator, with a public dashboard that shows who is breaking in,
where they come from, and what they type once they think they are inside.

**Watch it live at [honeypot.brezgis.com](https://honeypot.brezgis.com).**

<img src="docs/demo.webp" alt="Stepping through the days on the attack map, where red marks the attackers who tried and amber the ones who got in" width="100%">

</div>

[Cowrie](https://github.com/cowrie/cowrie) plays the server. It accepts some of the logins, offers a fake shell, and logs everything.
This repo reads those logs and draws the page.

- The **map** shows where each day's attempts came from. Red tried, amber got in, and pulsing means active in the last 90 minutes.
- Every attacker gets a **nickname** made from their country and the most distinctive thing they did, such as `dragon_xmrig`. Click
  one to fly to it on the map.
- **Greatest Hits** and **Successful Logins** describe what people did after getting in, with notes on each command.
- **Campaigns** and **Networks** group the attackers by known botnet and by address block.
- The charts cover the last 60 days, and the page updates itself every 30 seconds.

<table>
<tr>
<td width="50%" align="center" valign="top">

<img src="docs/attacker.webp" alt="Clicking an attacker in the list, so that the map flies to Paris and opens a card about them" width="100%">

Clicking a nickname flies to that attacker on the map.

</td>
<td width="50%" align="center" valign="top">

<img src="docs/logins.webp" alt="Scrolling through the commands that attackers typed after getting in" width="100%">

Successful Logins shows what they typed, with a note on what it does.

</td>
</tr>
</table>

<p align="center"><img src="docs/greatest-hits.webp" alt="Greatest Hits, with a one-sentence account of what each attacker did" width="100%"></p>

## The bait

The fake machine has a Solana wallet with seed phrases in its `.env`, credentials left in `.bash_history`, validator keys and
configuration files, and a service called `solana-validator`. Many attackers try Solana logins such as `solana:solana` and
`validator:validator`.

## How it works

```
Internet → Port 22 (iptables NAT) → Cowrie honeypot (sandboxed)
                                          ↓
                                      JSON logs
                                          ↓
                     generate.py (parse + GeoIP + LLM describe + render HTML)
                                          ↓
                                    dashboard.html (self-contained)
                                          ↓
                           serve.py ← nginx reverse proxy (HTTPS)

                     analytics.py (incremental session analysis, geo tracking)
```

The descriptions come from three layers. A dictionary and a set of patterns explain the common commands at once, and a small local
model run by Ollama describes the sessions that match nothing. Its answers are cached, and the dashboard still works when the model
is off.

Everything an attacker controls is escaped before it reaches the page, `serve.py` listens only on localhost and serves only the
dashboard, and the page never shows the server's own configuration.

## Run it

You need a server that you are comfortable exposing to the internet, a running
[Cowrie](https://docs.cowrie.org/), and Docker. **Move your real SSH to another port first.** Ollama and nginx are
optional, for the descriptions and for HTTPS.

```bash
git clone https://github.com/brezgis/honeypot-dashboard.git
cd honeypot-dashboard
mkdir -p data && sudo chown -R 10001:10001 data
docker compose up -d --build     # serves http://127.0.0.1:9999
make test                        # runs the test suite in the same Python
```

<details>
<summary>Full setup, with Cowrie, nginx, and running without Docker</summary>

Running without Docker needs Python 3.12 or newer. Steps 4 and 5 are only for that case.

#### 1. Install Cowrie

Follow the [official Cowrie installation guide](https://cowrie.readthedocs.io/en/latest/INSTALL.html). Key steps:

```bash
# Create cowrie user
sudo adduser --disabled-password cowrie

# Clone and set up Cowrie
sudo -u cowrie git clone https://github.com/cowrie/cowrie /home/cowrie/cowrie
cd /home/cowrie/cowrie
sudo -u cowrie python3 -m venv cowrie-env
sudo -u cowrie ./cowrie-env/bin/pip install -r requirements.txt

# Configure Cowrie to listen on a high port (e.g., 2223)
# Then redirect port 22 to it via iptables:
sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2223

# Move your real SSH to a non-standard port first!

# A raw iptables rule does NOT survive a reboot (and the Docker daemon rebuilds
# the nat table on start and can drop it). Install the bundled unit to re-apply
# the redirect on every boot, ordered after Docker:
sudo cp deploy/honeypot-redirect.service /etc/systemd/system/
sudo systemctl enable --now honeypot-redirect.service
```

#### 2. Install the Dashboard

```bash
# Clone this repo
git clone https://github.com/brezgis/honeypot-dashboard.git /home/dashboard

# Install Ollama (optional, for LLM descriptions)
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen3.5:9b  # the default model in generate.py — or edit llm_generate() to use another

# The dashboard reads logs from Cowrie's default location:
#   /home/cowrie/cowrie/var/log/cowrie/cowrie.json
# If your Cowrie logs are elsewhere, set COWRIE_LOG_PATH (see Configuration).
```

#### 3. Configure nginx

Example nginx config for HTTPS with Let's Encrypt:

```nginx
limit_req_zone $binary_remote_addr zone=dashboard:10m rate=5r/s;

server {
    listen 443 ssl;
    server_name your-domain.example.com;

    ssl_certificate /etc/letsencrypt/live/your-domain.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/your-domain.example.com/privkey.pem;

    limit_req zone=dashboard burst=10 nodelay;
    auth_basic "Honeypot Dashboard";
    auth_basic_user_file /etc/nginx/.htpasswd;

    location / {
        proxy_pass http://127.0.0.1:9999;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
    }
}
```

Create the password file:
```bash
sudo apt install apache2-utils
sudo htpasswd -c /etc/nginx/.htpasswd your-username
```

#### 4. Set Up Cron Jobs

```bash
# Run as the dashboard user (not root)
crontab -e

# Regenerate dashboard every 5 minutes
*/5 * * * * cd /home/dashboard/app && /usr/bin/python3 generate.py >> /var/log/honeypot-dashboard.log 2>&1

# Run analytics every 5 minutes (stagger by 2 minutes to avoid contention)
2-57/5 * * * * cd /home/dashboard/app && /usr/bin/python3 analytics.py >> /var/log/honeypot-analytics.log 2>&1
```

#### 5. Start the Server

```bash
# Run serve.py as a systemd service or in screen/tmux
cd /home/dashboard/app
python3 serve.py
```

Or create a systemd service:
```ini
[Unit]
Description=Honeypot Dashboard Server
After=network.target

[Service]
User=dashboard
WorkingDirectory=/home/dashboard/app
ExecStart=/usr/bin/python3 serve.py
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

</details>

<details>
<summary>More about the container, and its settings</summary>

The dashboard ships as a single container that supervises `serve.py` plus the
periodic `generate.py` / `analytics.py` runs (`app/scheduler.py` — no host cron or
systemd unit needed). It uses **host networking**, so it binds `127.0.0.1:9999`
and reaches host Ollama on `localhost:11434` exactly like the bare-metal process
did — the nginx config in front of it (step 3) needs no changes.

Cowrie and Ollama remain host services; the container mounts Cowrie's log
directory read-only and writes its caches/output to a bind-mounted `./data` dir.

```bash
# 1. Get the code onto the host
git clone https://github.com/brezgis/honeypot-dashboard.git /opt/honeypot-dashboard
cd /opt/honeypot-dashboard

# 2. Free port 9999 by stopping any bare-metal dashboard service
sudo systemctl disable --now honeypot-dashboard.service   # if it exists

# 3. (Optional but recommended) seed ./data with existing caches so the first
#    run doesn't re-fetch thousands of GeoIP lookups / re-generate descriptions
mkdir -p data
sudo cp /home/dashboard/app/{geoip_cache.json,description_cache.json,analytics.json,dashboard.html} data/ 2>/dev/null || true

# 4. Build and start
docker compose up -d --build
docker compose logs -f --tail=50    # watch the first generate/analytics run
```

The container restarts automatically (`restart: unless-stopped`). To run the
test suite in a matching Python 3.12 container: `make test`.

All set in `docker-compose.yml`; the same variables work for a bare-metal run.

| Variable | Default | Description |
|----------|---------|-------------|
| `COWRIE_LOG_PATH` | `/home/cowrie/cowrie/var/log/cowrie/cowrie.json` | Cowrie JSON log location (`/cowrie-logs/cowrie.json` in-container) |
| `HONEYPOT_DATA_DIR` | next to the scripts | Where caches, `analytics.json`, and `dashboard.html` are written (`/data` in-container) |
| `OLLAMA_URL` | `http://localhost:11434` | Ollama endpoint for LLM descriptions |
| `SERVE_HOST` | `127.0.0.1` | Address `serve.py` binds (set `0.0.0.0` for bridge networking) |
| `SERVE_PORT` | `9999` | HTTP server port |
| `REGEN_INTERVAL` | `300` | Seconds between dashboard/analytics regenerations |
| `SERVE_REGEN_ON_START` | `1` | Whether `serve.py` regenerates on startup (the scheduler sets `0`) |

The container runs as **non-root** (uid 10001) and joins the host's `cowrie`
group for log reads — check `getent group cowrie` and adjust the `group_add`
gid in `docker-compose.yml` if yours isn't `988`. Because the container is
non-root, the bind-mounted `./data` must be writable by that uid — one-time on
the host:

```bash
sudo chown -R 10001:10001 data
```

A few other settings live at the top of each script.

| Setting | File | Default | Description |
|---------|------|---------|-------------|
| `LOCAL_TZ` | `generate.py` | `America/New_York` | Timezone for dashboard timestamps |
| `MIN_REGEN_INTERVAL` | `serve.py` | `30` | Minimum seconds between on-demand regenerations |
| `RETENTION_DAYS` | `analytics.py` | `30` | Days to keep analytics data before pruning |

The model is named in `llm_generate()` in `generate.py`, and any Ollama model works.

</details>

<details>
<summary>Keeping it running</summary>

- **`honeypot-redirect.service`** + **`docker-honeypot-redirect.conf`** — keep the
  port-22 → Cowrie(2223) iptables redirect in place across reboots *and* Docker
  daemon restarts (Docker rebuilds the nat table on start and can drop the rule):

  ```bash
  sudo cp deploy/honeypot-redirect.service /etc/systemd/system/
  sudo systemctl enable --now honeypot-redirect.service
  sudo mkdir -p /etc/systemd/system/docker.service.d
  sudo cp deploy/docker-honeypot-redirect.conf /etc/systemd/system/docker.service.d/honeypot-redirect.conf
  sudo systemctl daemon-reload
  ```

- **`honeypot-watchdog.sh`** — emails (via Resend) if the redirect goes missing,
  the container stops, the dashboard stops regenerating, or Cowrie stops
  capturing. Install, configure, and cron it:

  ```bash
  sudo cp deploy/honeypot-watchdog.sh /usr/local/bin/ && sudo chmod 755 /usr/local/bin/honeypot-watchdog.sh
  sudo tee /etc/honeypot-watchdog.env >/dev/null <<'EOF'
  RESEND_API_KEY=re_...
  ALERT_FROM="Honeypot Watchdog <honeypot@mail.example.com>"
  ALERT_TO=you@example.com
  DASHBOARD_URL=https://your-domain.example.com/
  EOF
  sudo chmod 600 /etc/honeypot-watchdog.env
  /usr/local/bin/honeypot-watchdog.sh --test     # confirm email delivery
  ( sudo crontab -l 2>/dev/null; echo '*/15 * * * * /usr/local/bin/honeypot-watchdog.sh' ) | sudo crontab -
  ```

</details>

<details>
<summary>How the descriptions are layered</summary>

1. **Layer 1 — Command annotations** (instant): A dictionary maps ~50 common commands to short technical notes (e.g., `uname -a` → "OS/kernel identification"). Plus ~40 regex patterns for compound commands.

2. **Layer 2 — Pattern matching** (instant): Regex-based classification of common attack patterns. Returns varied descriptions (8+ options per category, seeded by IP hash for deterministic output).

3. **Layer 3 — LLM generation** (cached): For novel sessions that don't match known patterns, a few-shot prompt sends the session details to a local Ollama model. The response is cached in `description_cache.json`, so each unique session is only described once.

</details>

<details>
<summary>File structure</summary>

```
honeypot-dashboard/
├── README.md
├── LICENSE
├── .gitignore
├── Dockerfile                  # Python 3.12 image for the dashboard
├── docker-compose.yml          # Containerized deployment (host networking)
├── Makefile                    # test / build / up / down / logs
├── requirements-test.txt       # pytest + syrupy + pytest-mock
├── deploy/                     # iptables-redirect units + email watchdog
├── docs/                       # screenshot
├── app/
│   ├── generate.py             # Log parser + GeoIP + LLM + HTML renderer
│   ├── serve.py                # HTTP server (localhost:9999, behind nginx)
│   ├── analytics.py            # Incremental analytics with byte-offset tracking
│   └── scheduler.py            # Container supervisor (serve + periodic regen)
├── tests/                      # pytest suite (parser, pipeline, XSS, regressions)
└── data/                       # Runtime data, bind-mounted to /data (gitignored)
    ├── dashboard.html          #   generated output
    ├── description_cache.json  #   LLM description cache
    ├── geoip_cache.json        #   GeoIP lookup cache
    └── analytics.json          #   aggregated analytics data
```

</details>

## Credits and licence

It is built on [Cowrie](https://github.com/cowrie/cowrie), [Ollama](https://ollama.ai/) and [Leaflet](https://leafletjs.com/), with
locations from [ip-api.com](https://ip-api.com/) and map tiles from Esri, HERE, Garmin and OpenStreetMap contributors.

[Anna Brezgis](https://brezgis.com) and Claude made it, and it is [MIT licensed](LICENSE).

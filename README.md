# Mugen Routes

Mugen Routes is a self-hosted gateway for Anthropic Messages, OpenAI Chat Completions, and OpenAI Responses. It translates between those formats, rotates configured upstream keys, and can fail over across endpoints. The dashboard manages routing and shows request logs with masked upstream key previews.

## Run locally

Requires Python 3.11 or newer.

```sh
git clone https://github.com/Naruto859/MugenRoutes.git
cd MugenRoutes
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
```

Set `ADMIN_PASSWORD` to a strong password of at least 16 ASCII characters and `GATEWAY_KEY` to a client key you generate. Configure upstream keys separately in the dashboard. The shell launcher reads exported environment variables. Docker Compose also reads an untracked local `.env` file when present.

```sh
python3 seed.py
PORT=8787 python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8787
```

Open `http://127.0.0.1:8787`, sign in, and add an upstream endpoint. Select its API mode, enter its API key, and configure direct routing or your own proxies. Keep the dashboard on a trusted interface and use HTTPS when exposing it through a reverse proxy.

To run in Docker, use `docker compose up --build`. The Compose file binds the gateway to localhost.

## Client configuration

Use `http://127.0.0.1:8787` for Anthropic clients and `http://127.0.0.1:8787/v1` as the OpenAI API base. Set the client API key to your gateway key or a client key issued in the dashboard.

## Gateway regression tests

Install pytest in the virtual environment, then run the gateway suite. Node.js is required for dashboard JavaScript coverage.

```sh
GATEWAY_DATA_DIR="$(mktemp -d)" python -m pytest -q \
  test_log_api_key_preview.py test_endpoint_reveal.py \
  test_dashboard_hermes_405.py test_gpt6_astra_tools.py \
  test_dialect_routing.py test_gateway_fix_batch.py \
  test_upstream_streaming_and_keepalive.py test_dashboard_translation_ui.py \
  test_primary_first_routing.py test_endpoint_key_guard.py \
  test_gateway_proxy_sse_webshare.py
```

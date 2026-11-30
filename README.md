# pycloudflared

python cloudflared wrapper

## Install

```sh
pip install pycloudflared
```

Cloudflare binaries will be downloaded the first time you run it.

## Usage

```bash
pycloudflared --help
```


### try_cloudflared

```py
from pycloudflared import try_cloudflare

try_cloudflare(port=7860)
```

A simple function to run trycloudflare within python.

### tunnel (named tunnel)

Run a named tunnel with your own token (from the Cloudflare Zero Trust
dashboard: Networks > Tunnels). The token must be passed explicitly
as the `tunnel_token` argument; there is no environment-variable
fallback.

```py
from pycloudflared import tunnel

tunnel(tunnel_token="<YOUR_TOKEN>")
```

The tunnel hostname is configured dashboard-side. Stop the tunnel with
`tunnel.terminate()`.

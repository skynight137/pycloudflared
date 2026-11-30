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
dashboard: Networks > Tunnels). The token is read from the
`tunnel_token` argument, or from the `CLOUDFLARED_TUNNEL_TOKEN`
environment variable.

```py
from pycloudflared import tunnel

tunnel(tunnel_token="<YOUR_TOKEN>")
```

Or with the token in the environment:

```sh
export CLOUDFLARED_TUNNEL_TOKEN=<YOUR_TOKEN>
```

```py
from pycloudflared import tunnel

tunnel()
```

The tunnel hostname is configured dashboard-side. Stop the tunnel with
`tunnel.terminate()`.

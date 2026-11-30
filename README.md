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
dashboard: Networks > Tunnels). The token is passed explicitly to
`Tunnel`; there is no environment-variable fallback. `Tunnel` with
no token (`token=None`) is a try-cloudflare tunnel instead — see
above.

```py
from pycloudflared import Tunnel

tunnel = Tunnel(token="<YOUR_TOKEN>")
tunnel()
```

The tunnel hostname is configured dashboard-side. Stop the tunnel with
`tunnel.terminate()`.

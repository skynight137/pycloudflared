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


### try_cloudflare (no token)

```py
from pycloudflared import Tunnel

t = Tunnel(port=7860)
info = t.run()          # info.tunnel = "https://<random>.trycloudflare.com"
t.terminate()
```

A simple way to run trycloudflare within python. `Tunnel` with no
token (`token=None`) is a try-cloudflare tunnel.

### tunnel (named tunnel)

Run a named tunnel with your own token (from the Cloudflare Zero Trust
dashboard: Networks > Tunnels). The token is passed explicitly to
`Tunnel`; there is no environment-variable fallback. `Tunnel` with
no token (`token=None`) is a try-cloudflare tunnel instead — see
above.

```py
from pycloudflared import Tunnel

t = Tunnel(token="<YOUR_TOKEN>")
info = t.run()          # info.hostname = "test.0x499.my.id"
t.terminate()
```

The tunnel hostname is configured dashboard-side. The token itself
does not contain it — `run()` reads the hostname back from
cloudflared's log and returns it as `info.hostname` (and
`info.tunnel` = `https://<hostname>`).

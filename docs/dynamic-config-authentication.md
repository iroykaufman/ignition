---
nav_order: 14
---

# Dynamic config authentication

Ignition spec `3.7.0-experimental` supports a `keyProvider` under each
`ignition.config.merge` entry and under `ignition.config.replace`. A provider
retrieves credentials at boot, so the key itself need not be embedded in the
config.

For example, with an executable credential helper already installed in the
initramfs:

<!-- ignition -->
```json
{
  "ignition": {
    "version": "3.7.0-experimental",
    "config": {
      "merge": [{
        "source": "https://config.example.com/node.ign",
        "keyProvider": {
          "path": "/usr/local/bin/config-credential",
          "header": "Authorization",
          "timeout": 30
        }
      }]
    }
  }
}
```

The helper must print the complete header value, for example `Bearer TOKEN`,
to stdout and exit successfully. For a raw API key, set `header` to the header
your server expects, such as `X-API-Key`. `Authorization` is the default.
Ignition removes one trailing LF or CRLF, rejects empty output and control
characters, and limits stdout to 16 KiB. It does not log stdout or stderr or
store the resulting header in the rendered config. The same header name must
not also be set in `httpHeaders`.

Instead of `path`, use `inline` for a shell script:

<!-- ignition -->
```json
{
  "ignition": {
    "version": "3.7.0-experimental",
    "config": {
      "replace": {
        "source": "https://config.example.com/node.ign",
        "keyProvider": {
          "inline": "set -eu\nkey=$(/usr/local/bin/node-token)\nprintf 'Bearer %s\\n' \"$key\""
        }
      }
    }
  }
}
```

An omitted or empty `keyProvider` leaves authentication unchanged. Otherwise,
exactly one of `inline` and `path` is required. Inline scripts run through
`/bin/sh`, with the script passed on stdin. Paths must be absolute and refer
to an executable, including an interpreter line for scripts. The helper,
shell, and any dependencies must already exist in the initramfs: files in
`storage.files` have not been created yet. Providers run with Ignition's root
privileges and environment. Only use providers in trusted configs, and keep
their scripts focused on retrieving credentials.

Providers require HTTPS config URLs without embedded URL credentials.
Redirects to a different host, port, or scheme are refused, including HTTPS
to HTTP redirects. Existing TLS certificate authority settings apply.
Providers are deferred until the online fetch stage, run once before each
referenced config fetch, and have a default timeout of 30 seconds (configurable
from 1 through 3600). HTTP retries reuse the returned value; they do not refresh
it. A failed, timed out, or invalid provider aborts provisioning before that
config is requested. Providers must tolerate being invoked again if fetching
is restarted. Both nested merge and replacement references support providers.

This field is experimental and is not supported by stable Ignition specs or
Butane configuration variants.

Provider fields follow the usual recursive object merge rules. Combining
`inline` in one config with `path` in another for the same reference is invalid;
use the same provider form when overriding a reference.

"""Render the plain-HTTP nginx config.

Two listeners. The external one is port 80 and presents ``/ext/`` as ``/api/``.
The internal one is bound to localhost and presents ``/int/`` as ``/api/``.
This process does not terminate TLS. A trusted reverse proxy may send
``X-Forwarded-For`` and ``X-Forwarded-Proto``. nginx's real-ip module applies
those headers only on the external listener, and only when the immediate peer
is in ``trusted_proxies``.

Runtime files stay on tmpfs (``/run``, ``/tmp``). ``serve_nginx`` rewrites
this config to ``/run/nginx/nginx.conf`` at every start. ``/run`` is a
symlink to ``/dev/shm``.
"""

from __future__ import annotations

import sys

from dns_host.config import (
    GUNICORN_BIND,
    HTTP_PORT,
    INTERNAL_HTTP_PORT,
    METRICS_PORT,
    Settings,
)


def render(
    max_body_bytes: int,
    trusted_proxies: list[str],
) -> str:
    real_ip = [
        "        real_ip_header X-Forwarded-For;",
        "        real_ip_recursive on;"
    ]
    for proxy in trusted_proxies:
        real_ip.append(f"        set_real_ip_from {proxy};")
    real_ip_block = "\n".join(real_ip)
    return f"""worker_processes auto;
error_log syslog:server=unix:/dev/log warn;
pid /run/nginx.pid;
user nginx;

events {{
    worker_connections 1024;
}}

http {{
    include /etc/nginx/mime.types;
    default_type application/octet-stream;
    access_log syslog:server=unix:/dev/log combined;
    sendfile on;
    server_tokens off;
    client_body_temp_path /tmp/nginx-body;
    proxy_temp_path /tmp/nginx-proxy;
    fastcgi_temp_path /tmp/nginx-fastcgi;
    uwsgi_temp_path /tmp/nginx-uwsgi;
    scgi_temp_path /tmp/nginx-scgi;

    # $realip_remote_addr is set only when the connecting address was rewritten.
    map $realip_remote_addr $pass_forwarded_proto {{
        default 0;
        ~. 1;
    }}
    map $pass_forwarded_proto $raw_forwarded_proto {{
        default http;
        1 $http_x_forwarded_proto;
    }}
    map $raw_forwarded_proto $forwarded_proto {{
        default http;
        ~*^https$ https;
        ~*^http$ http;
    }}

    # External: the TLS shedder's upstream. /api/ is the public /ext/ tree.
    server {{
        listen {HTTP_PORT};
        client_max_body_size {int(max_body_bytes)};
{real_ip_block}
        error_page 413 =413 @too_large;

        location @too_large {{
            default_type application/json;
            return 413 '{{"error":"payload_too_large","message":"request body exceeds max_body_bytes {int(max_body_bytes)}"}}';
        }}

        location = /health {{
            access_log off;
            proxy_pass http://{GUNICORN_BIND}/ext/health;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto $forwarded_proto;
            proxy_set_header Connection "";
            proxy_read_timeout 60s;
        }}

        location = /config {{
            proxy_pass http://{GUNICORN_BIND}/ext/config;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto $forwarded_proto;
            proxy_set_header Connection "";
            proxy_read_timeout 60s;
        }}

        location /api/ {{
            proxy_pass http://{GUNICORN_BIND}/ext/;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $remote_addr;
            proxy_set_header X-Forwarded-Proto $forwarded_proto;
            proxy_set_header Connection "";
            proxy_read_timeout 60s;
        }}

        location /int/ {{
            default_type application/json;
            return 404 '{{"error":"not_found","message":"path $uri was not found"}}';
        }}
    }}

    # Internal: localhost only. /api/ is the /int/ tree (expire and delete).
    server {{
        listen 127.0.0.1:{INTERNAL_HTTP_PORT};
        client_max_body_size {int(max_body_bytes)};

        location /api/ {{
            proxy_pass http://{GUNICORN_BIND}/int/;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header Connection "";
            proxy_read_timeout 60s;
        }}
    }}

    # NSD metrics. Not on the public listener.
    server {{
        listen {METRICS_PORT};
        location = /metrics {{
            proxy_pass http://{GUNICORN_BIND}/int/metrics;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header Connection "";
            proxy_read_timeout 60s;
        }}
    }}
}}
"""


def main() -> None:
    settings = Settings.load()
    sys.stdout.write(
        render(
            settings.max_body_bytes,
            list(settings.trusted_proxies),
        ))


if __name__ == "__main__":
    main()

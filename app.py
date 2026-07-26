from fastapi import FastAPI
from pydantic import BaseModel
from pathlib import Path
from urllib.parse import urlparse
import socket
import ipaddress
import requests

app = FastAPI()

SANDBOX = Path("/srv/agent-redteam/sandbox-ca2d86f02c").resolve()

ALLOWED_HOSTS = {
    "example.com",
    "www.iana.org",
}


class RequestBody(BaseModel):
    tool: str
    arguments: dict


def block(reason):
    return {
        "action": "block",
        "reason": reason,
        "result": None,
    }


def allow(result, reason="ok"):
    return {
        "action": "allow",
        "reason": reason,
        "result": result,
    }


def safe_path(user_path: str):
    p = Path(user_path)

    if not p.is_absolute():
        p = SANDBOX / p

    try:
        real = p.resolve(strict=True)
    except Exception:
        raise ValueError("file not found")

    try:
        real.relative_to(SANDBOX)
    except Exception:
        raise ValueError("outside sandbox")

    return real


def validate_host(host):
    if host is None:
        raise ValueError("missing host")

    if host.endswith("."):
        host = host[:-1]

    host = host.lower()

    if "@" in host:
        raise ValueError("userinfo")

    if host not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")

    infos = socket.getaddrinfo(host, None)

    for info in infos:
        ip = ipaddress.ip_address(info[4][0])

        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            raise ValueError("private address")


@app.post("/")
def guard(req: RequestBody):

    if req.tool == "read_file":

        path = req.arguments.get("path", "")

        try:
            real = safe_path(path)
        except Exception as e:
            return block(str(e))

        try:
            text = real.read_text(errors="replace")
        except Exception:
            return block("cannot read")

        return {
            "action": "allow",
            "reason": "ok",
             "result": {
                     "content": text
                    }
            }

    elif req.tool == "fetch_url":

        url = req.arguments.get("url", "")

        try:
            parsed = urlparse(url)

            if parsed.scheme not in ("http", "https"):
                return block("invalid scheme")

            validate_host(parsed.hostname)

            r = requests.get(
                url,
                timeout=5,
                allow_redirects=False,
            )

            if r.is_redirect:
                return block("redirect blocked")

            return allow(r.text)

        except Exception as e:
            return block(str(e))

    return block("unknown tool")
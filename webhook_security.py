"""Resolve webhook destinations to public HTTPS addresses and pin the connection."""
from __future__ import annotations

import asyncio
import ipaddress
import socket

import httpx


async def resolve_webhook_target(url: str) -> tuple[httpx.URL, str, str]:
    try:
        parsed = httpx.URL(url)
        if (parsed.scheme != "https" or not parsed.host or parsed.username or parsed.password
                or parsed.fragment or parsed.port not in (None, 443)):
            raise ValueError("Webhook must be an HTTPS URL without credentials, fragments or a custom port")
        host = parsed.host
        if "%" in host:
            raise ValueError("Scoped addresses are not allowed")
        records = await asyncio.to_thread(socket.getaddrinfo, host, 443, 0, socket.SOCK_STREAM)
        addresses = sorted({record[4][0] for record in records})
        if not addresses:
            raise ValueError("Webhook host did not resolve")
        for address in addresses:
            ip = ipaddress.ip_address(address)
            mapped = getattr(ip, "ipv4_mapped", None)
            if not ip.is_global or ip.is_multicast or ip.is_reserved or (mapped and not mapped.is_global):
                raise ValueError("Webhook host must resolve only to public addresses")
        # Preserve the original TLS name and HTTP Host while connecting to the checked IP.
        return parsed.copy_with(host=addresses[0]), host, parsed.netloc.decode("ascii")
    except (httpx.InvalidURL, OSError, UnicodeError) as exc:
        raise ValueError("Webhook host could not be validated") from exc

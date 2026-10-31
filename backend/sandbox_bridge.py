from sandbox_backends import get_sandbox_backend


async def execute_cdr_worker(target_url: str, task_id: str) -> dict:
    """Dispatch to the configured sandbox backend."""
    return await get_sandbox_backend().execute(target_url, task_id)


async def terminate_task(task_id: str) -> bool:
    """Kill the sandbox (process or container) running task_id. Returns True if something was actually killed."""
    return await get_sandbox_backend().terminate(task_id)


async def rotate_tor_circuits() -> tuple[bool, str]:
    """Ask the tor-proxy control port for NEWNYM. Returns (rotated, reason). Never claims success it did not get."""
    import os
    import asyncio
    host = os.getenv("TOR_CONTROL_HOST")
    port = int(os.getenv("TOR_CONTROL_PORT", "9051"))
    password = os.getenv("TOR_CONTROL_PASSWORD")
    if not host or not password:
        return False, "TOR_CONTROL_NOT_CONFIGURED"
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=3)
        escaped = password.replace("\\", "\\\\").replace('"', '\\"')
        writer.write(f'AUTHENTICATE "{escaped}"\r\nSIGNAL NEWNYM\r\nQUIT\r\n'.encode())
        await writer.drain()
        data = await asyncio.wait_for(reader.read(512), timeout=3)
        writer.close()
        ok = data.decode(errors="ignore").count("250 OK") >= 2
        return ok, "NEWNYM_SENT" if ok else "TOR_CONTROL_REJECTED"
    except Exception as exc:
        return False, f"TOR_CONTROL_UNREACHABLE:{type(exc).__name__}"

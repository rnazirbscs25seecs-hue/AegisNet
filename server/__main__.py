"""Entry point for running the DuoLane Server (PyQt6 dashboard or --headless CLI)."""

from __future__ import annotations

import argparse
import asyncio
import logging

from common.protocol import DEFAULT_TCP_PORT, DEFAULT_UDP_PORT
from server.net import DuoLaneServer


async def _run_headless(host: str, tcp_port: int, udp_port: int) -> None:
    server = DuoLaneServer(host=host, tcp_port=tcp_port, udp_port=udp_port)
    await server.start()
    print(f"DuoLane server running (headless) on TCP:{server.bound_tcp_port} UDP:{server.bound_udp_port}")
    try:
        while True:
            await asyncio.sleep(3600)
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        await server.stop()


def main() -> None:
    parser = argparse.ArgumentParser(description="DuoLane Hybrid TCP/UDP Server")
    parser.add_argument("--host", default="0.0.0.0", help="Bind IP address (0.0.0.0 = reachable from other machines on the LAN)")
    parser.add_argument("--tcp-port", type=int, default=DEFAULT_TCP_PORT)
    parser.add_argument("--udp-port", type=int, default=DEFAULT_UDP_PORT)
    parser.add_argument("--headless", action="store_true", help="Run without PyQt6 UI")
    parser.add_argument("--debug", action="store_true", help="Enable verbose logging")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    if args.headless:
        try:
            asyncio.run(_run_headless(args.host, args.tcp_port, args.udp_port))
        except KeyboardInterrupt:
            pass
    else:
        from server.ui.dashboard import run_server_dashboard

        raise SystemExit(run_server_dashboard(args.host, args.tcp_port, args.udp_port))


if __name__ == "__main__":
    main()

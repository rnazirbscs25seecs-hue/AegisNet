"""Entry point for running the AegisNet Client (PyQt6 GUI)."""

from __future__ import annotations

import argparse
import logging

from common.protocol import DEFAULT_TCP_PORT, DEFAULT_UDP_PORT


def main() -> None:
    parser = argparse.ArgumentParser(description="AegisNet Hybrid TCP/UDP Client")
    parser.add_argument("--host", default="127.0.0.1", help="Server IP/hostname")
    parser.add_argument("--tcp-port", type=int, default=DEFAULT_TCP_PORT)
    parser.add_argument("--udp-port", type=int, default=DEFAULT_UDP_PORT)
    parser.add_argument("--nick", default="alice", help="Client nickname")
    parser.add_argument("--debug", action="store_true", help="Enable verbose logging")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.debug else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    from client.ui.app import run_client_app

    raise SystemExit(
        run_client_app(
            host=args.host,
            tcp_port=args.tcp_port,
            udp_port=args.udp_port,
            nickname=args.nick,
        )
    )


if __name__ == "__main__":
    main()

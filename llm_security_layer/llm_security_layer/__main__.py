"""CLI entrypoint for scanning prompts/outputs and running the security gateway server."""

from __future__ import annotations

import argparse
import json
import sys

from .models import PolicyPreset, SecurityPolicy
from .pipeline import SecurityLayer
from .server import create_server


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="llm_security_layer",
        description="LLM Security Layer CLI for prompt injection, jailbreak, and data leak defense.",
    )
    parser.add_argument(
        "--preset",
        choices=["strict", "balanced", "permissive"],
        default="balanced",
        help="Security policy preset",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_in = sub.add_parser("scan-input", help="Inspect a user prompt for threats/DLP")
    scan_in.add_argument("text", help="Prompt text to inspect")

    scan_out = sub.add_parser("scan-output", help="Inspect a model output for leaks/DLP")
    scan_out.add_argument("text", help="Output text to inspect")
    scan_out.add_argument("--system-prompt", default=None, help="Original system prompt")
    scan_out.add_argument("--canary", default=None, help="Injected canary token")

    serve_cmd = sub.add_parser("serve", help="Run the HTTP security gateway server")
    serve_cmd.add_argument("--host", default="127.0.0.1")
    serve_cmd.add_argument("--port", type=int, default=8080)

    args = parser.parse_args(argv)
    layer = SecurityLayer(SecurityPolicy.from_preset(PolicyPreset(args.preset)))

    if args.command == "scan-input":
        res = layer.inspect_input(args.text)
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.allowed else 2

    if args.command == "scan-output":
        res = layer.inspect_output(
            args.text, system_prompt=args.system_prompt, canary_token=args.canary
        )
        print(json.dumps(res.to_dict(), indent=2))
        return 0 if res.allowed else 2

    if args.command == "serve":
        srv = create_server(host=args.host, port=args.port, security=layer)
        print(f"LLM Security Gateway listening on http://{args.host}:{args.port}")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            srv.shutdown()
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())

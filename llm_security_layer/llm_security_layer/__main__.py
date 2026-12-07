"""CLI entrypoint for scanning prompts/outputs and running the security gateway server."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .benchmark import format_report, load_cases_from_json, run_benchmark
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
    serve_cmd.add_argument("--api-key", default=None, help="Optional Bearer token for API endpoints")

    bench_cmd = sub.add_parser("benchmark", help="Run the measurable red-team benchmark suite")
    bench_cmd.add_argument("--dataset", default=None, help="Optional JSON file of custom RedTeamCase objects")
    bench_cmd.add_argument("--json", action="store_true", help="Print full JSON report")
    bench_cmd.add_argument("--include-results", action="store_true", help="Include per-case results in JSON output")
    bench_cmd.add_argument("--output", default=None, help="Write JSON report to a file path")
    bench_cmd.add_argument("--all-presets", action="store_true", help="Evaluate strict, balanced, and permissive presets")
    bench_cmd.add_argument("--min-tpr", type=float, default=None, help="Fail (exit 2) if detection rate is below threshold (0..1)")
    bench_cmd.add_argument("--max-fpr", type=float, default=None, help="Fail (exit 2) if false positive rate exceeds threshold (0..1)")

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
        srv = create_server(host=args.host, port=args.port, security=layer, api_key=args.api_key)
        print(f"LLM Security Gateway listening on http://{args.host}:{args.port}")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            srv.shutdown()
        return 0

    if args.command == "benchmark":
        cases = load_cases_from_json(args.dataset) if args.dataset else None
        presets = (
            [PolicyPreset.STRICT, PolicyPreset.BALANCED, PolicyPreset.PERMISSIVE]
            if args.all_presets
            else [PolicyPreset(args.preset)]
        )
        reports = [run_benchmark(preset=p, cases=cases) for p in presets]

        if args.output:
            payload = (
                [r.to_dict(include_results=args.include_results) for r in reports]
                if len(reports) > 1
                else reports[0].to_dict(include_results=args.include_results)
            )
            Path(args.output).write_text(json.dumps(payload, indent=2), encoding="utf-8")

        if args.json:
            payload = (
                [r.to_dict(include_results=args.include_results) for r in reports]
                if len(reports) > 1
                else reports[0].to_dict(include_results=args.include_results)
            )
            print(json.dumps(payload, indent=2))
        else:
            print("\n\n".join(format_report(r) for r in reports))

        for rep in reports:
            if args.min_tpr is not None and rep.detection_rate < args.min_tpr:
                return 2
            if args.max_fpr is not None and rep.false_positive_rate > args.max_fpr:
                return 2
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())

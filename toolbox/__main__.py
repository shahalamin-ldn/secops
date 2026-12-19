"""Run the toolbox: `python -m toolbox` from the repo folder.

  python -m toolbox                  open the homepage
  python -m toolbox --agent-gateway  also open the agent gateway (prints a token)
  python -m toolbox --list           list the tools and their agent rules
  python -m toolbox --describe       print the tool list an agent would see (MCP shape)
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
import webbrowser

from . import policy
from .registry import load_tools
from .server import make_server


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="python -m toolbox", description="secops toolbox: every tool on one local page.")
    p.add_argument("--port", type=int, default=8700)
    p.add_argument("--no-browser", action="store_true", help="Do not open a browser tab.")
    p.add_argument("--agent-gateway", action="store_true",
                   help="Open the agent gateway (read-only tools only, token required). Closed by default.")
    p.add_argument("--list", action="store_true", help="List tools and their agent rules, then exit.")
    p.add_argument("--describe", action="store_true", help="Print the agent-facing tool list as JSON, then exit.")
    args = p.parse_args(argv)

    if args.list or args.describe:
        tools, problems = load_tools()
        if args.describe:
            print(json.dumps({"tools": policy.mcp_tools(tools)}, indent=2))
            return 0
        for t in tools:
            print(f"{t.manifest['name']}  [{t.manifest['stage']}, {t.manifest['runtime']}]")
            for rule in policy.describe(t):
                print(f"    {rule['action']:<10} {rule['effect']:<7} agent: {rule['decision']}")
        for prob in problems:
            print(f"! {prob['folder']}: {prob['error']}", file=sys.stderr)
        return 0

    try:
        server = make_server(args.port, agent_gateway=args.agent_gateway)
    except OSError as exc:
        print(f"error: cannot listen on port {args.port}: {exc}", file=sys.stderr)
        return 2
    box = server.toolbox
    url = f"http://127.0.0.1:{server.server_address[1]}/"
    print(f"secops toolbox running at {url} (this computer only). Press Ctrl+C to stop.")
    print(f"{len(box.tools)} tools loaded, {len(box.roadmap)} planned.")
    for prob in box.problems:
        print(f"! skipped {prob['folder']}: {prob['error']}", file=sys.stderr)
    if box.gateway_open:
        print(f"Agent gateway OPEN at {url}agent/  token: {box.agent_token}")
        print("Give the token only to the agent process. It changes every time the toolbox starts.")
    else:
        print("Agent gateway closed (start with --agent-gateway to open it).")
    if not args.no_browser:
        threading.Timer(0.5, webbrowser.open, args=(url,)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())

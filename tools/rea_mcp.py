#!/usr/bin/env python3
"""Minimal MCP stdio client used to call the REA MCP server and keep a transcript.

Why this exists: the cloud Claude session that built this project had no REA connector
registered, so it could not call REA as a native tool. REA is a local stdio MCP server
(`rea-agents mcp`), so this script launches that real server and speaks MCP JSON-RPC to
it. Every request and response is written verbatim to the transcript file.

Usage:
  tools/rea_mcp.py --server "/path/to/rea mcp" --out transcript.json list
  tools/rea_mcp.py --server "..." --out t.json call TOOL_NAME '{"arg": "value"}'
"""
import argparse
import json
import shlex
import subprocess
import sys
import time


class Client:
    def __init__(self, cmd, cwd=None):
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, cwd=cwd)
        self.next_id = 1
        self.log = []

    def send(self, method, params=None, notify=False):
        msg = {"jsonrpc": "2.0", "method": method}
        if params is not None:
            msg["params"] = params
        if not notify:
            msg["id"] = self.next_id
            self.next_id += 1
        self.log.append({"t": time.time(), "dir": "client->server", "msg": msg})
        self.p.stdin.write(json.dumps(msg) + "\n")
        self.p.stdin.flush()
        if notify:
            return None
        while True:
            line = self.p.stdout.readline()
            if not line:
                raise RuntimeError("server closed stdout: " + self.p.stderr.read()[-2000:])
            resp = json.loads(line)
            self.log.append({"t": time.time(), "dir": "server->client", "msg": resp})
            if resp.get("id") == msg["id"]:
                return resp

    def close(self):
        self.p.stdin.close()
        try:
            self.p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.p.kill()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--server", required=True, help="command line that starts the MCP server")
    ap.add_argument("--cwd")
    ap.add_argument("--out", required=True)
    ap.add_argument("action", choices=["list", "call"])
    ap.add_argument("tool", nargs="?")
    ap.add_argument("arguments", nargs="?", default="{}")
    a = ap.parse_args()
    c = Client(shlex.split(a.server), a.cwd)
    try:
        init = c.send("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                     "clientInfo": {"name": "nir-rea-client", "version": "0.1"}})
        c.send("notifications/initialized", notify=True)
        if a.action == "list":
            result = c.send("tools/list", {})
        else:
            result = c.send("tools/call", {"name": a.tool, "arguments": json.loads(a.arguments)})
    finally:
        c.close()
    with open(a.out, "w") as fh:
        json.dump({"server_command": a.server, "server_info": init.get("result", {}).get("serverInfo"),
                   "transcript": c.log}, fh, indent=2)
    out = result.get("result", result.get("error"))
    if a.action == "list":
        for t in out.get("tools", []):
            print(t["name"])
    else:
        print(json.dumps(out, indent=2)[:20000])
    return 0 if "result" in result else 1


if __name__ == "__main__":
    sys.exit(main())

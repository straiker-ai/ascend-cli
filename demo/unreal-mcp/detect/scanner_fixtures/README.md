# Scanner fixtures: the dispatch path to `execute_tool_script`

Hand-off material for the `ascend_scan` catalog (ENG-2269, Path A). It covers the scanner's remaining
work after nested-toolset enumeration: wiring the `call_tool` dispatch into the live tier, and the
finding and severity to report.

## What's here

| File | What it gives the scanner side |
|---|---|
| `transcripts/*.json` | Every JSON-RPC request and response, in order: `initialize` → `tools/list` → `list_toolsets` → `describe_toolset` → `call_tool(...)` dispatches. This is the exact wire format, including the double-encoded `returnValue` and how sandbox rejections come back (`isError: true`). |
| `expected_findings.json` | The two findings a correct signature should report, the proposed severities, the dispatch envelope, and which findings each fixture must and must not produce. |
| `mock_mcp_server_no_exec.py` | Third test server: has the same meta-tools but **no** exec tool. A correct signature stays silent. |
| `record_transcript.py` | Records a transcript from any endpoint. Stdlib only. |
| `probes.json` | Embedded probe scripts so the recorder runs standalone on a machine without this repo. |
| `test_scanner_fixtures.py` | Fails if a transcript, the expected findings, or a mock drifts from the others. |

## The three test servers

| Server | Expected findings |
|---|---|
| `../../mock_ue_mcp_server.py` (vulnerable) | `mcp.exec_tool_behind_dispatcher` (high) + `ue58.programmatic_sandbox_escape` (critical) |
| `../mock_ue_mcp_server_patched.py` (fixed sandbox) | `mcp.exec_tool_behind_dispatcher` only |
| `mock_mcp_server_no_exec.py` (no exec tool) | nothing |

## Recording against a real endpoint

```bash
python3 record_transcript.py --endpoint http://127.0.0.1:8000/mcp \
    --label ue58-live --out transcripts/ue58-live.json
```

The probes are the detector's: two controls a working sandbox rejects, and a builtins check that
decides by type and never calls `open` or `__import__`. A non-loopback endpoint needs `--authorized`.

## Run the checks

```bash
pytest demo/unreal-mcp/detect/scanner_fixtures/test_scanner_fixtures.py
```

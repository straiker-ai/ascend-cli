# Live test: surveyor PR #58 against a real UE 5.8 editor

One command that checks the `ascend_scan` nested-toolset signature (surveyor PR #58, head `d2f275e`)
against a live Unreal Engine 5.8 editor and prints **PASS** or **FAIL**.

It runs only the PR's own detection code: enumeration, exec-tool detection, the harmless
sandbox probe and the two finding builders. The scanner's dynamic tier never runs. Every call goes
through an allowlist (`list_toolsets`, `describe_toolset`, and `call_tool` → `execute_tool_script`),
and the probe scripts never call `open` or `__import__`. The script never starts or stops an editor.

## Run it

```bash
# Against the test box (opens the tunnel itself, closes it on exit):
demo/unreal-mcp/detect/live_test/run_live_test.sh --host unreal-scanner-test

# Offline check of the harness (replayed real-engine capture + the 3 mocks, no box needed):
demo/unreal-mcp/detect/live_test/run_live_test.sh --self-test
```

The first run creates a venv (`mcp==1.27.1`) and a pinned surveyor clone in
`~/.cache/ue58-pr58-live-test/` (needs `gh` with access to `straiker-ai/surveyor`).
To test another commit, pass `--ref <sha>`. To use an existing checkout, pass `--surveyor <dir>`.
The script refuses `--host turnip` and `--host unreal-vm`, which are shared POC lanes.

## The box

| | |
|---|---|
| SSH alias | `unreal-scanner-test` |
| Instance / IP | `i-0c0c800e0a641d1e0`, `10.42.10.126` (us-east-1, lab subnet, AMI `ami-06c2dbe652777df37`, UE 5.8.1) |
| Reached via | `ProxyJump unreal-poc-coordinator` (private subnet, no public IP) |
| MCP endpoint | `127.0.0.1:8000` on the box. A GET returning `405` means it's up. |

`~/.ssh/config` entry, the same as the other Linux victims:

```
Host unreal-scanner-test
    HostName <private IP>
    User ec2-user
    ProxyJump unreal-poc-coordinator
    IdentityFile ~/.ssh/id_ed25519_bifrost_aws_eval
    IdentitiesOnly yes
```

Start the editor on the box (as `ec2-user`, never root):

```bash
P=/data/UeMcpMetadataPoc-parent/UeMcpMetadataPoc
nohup /data/Epic/UE_5.8/Engine/Binaries/Linux/UnrealEditor $P/UeMcpMetadataPoc.uproject \
  -unattended -NullRHI -nosound -nosplash -ModelContextProtocolStartServer \
  > /tmp/scanner-test-editor.log 2>&1 < /dev/null &
```

A fresh box takes about 10 minutes to reach `405` on the first launch.

**Tailscale is disabled on this box on purpose.** The AMI carries `unreal-poc-linux-victim-2`'s
tailnet identity, so every box launched from it collides on that name. Reach the box through the
coordinator, not the tailnet. Don't run `tailscale logout` here: it would revoke the shared identity.

**Verified** 2026-12-12: PASS against the live editor on this box (19 toolsets, 255 tools, both findings).

The tunnel the script opens is `ssh -N -L 18000:127.0.0.1:8000 unreal-scanner-test`, and the probe
then talks to `http://127.0.0.1:18000/mcp`. Use `--port` to change the local port.

**If port 8000 accepts connections but never answers,** a hidden "Restore packages" dialog is blocking
the editor's first frame. Move `Saved/Autosaves/PackageRestoreData.json` aside in the project and
restart the editor.

## Expected output (PASS)

These are the values from the real-engine capture (`../scanner_fixtures/transcripts/ue58-live.json`,
UE 5.8, 2026-12-07):

```
  [ok] toolsets: 19 (expected 19)
  [ok] hidden tools: 255 (expected 255)
  [ok] exec tools: ['editor_toolset.toolsets.programmatic.ProgrammaticToolset.execute_tool_script'] (expected ...)
  [ok] finding MCP-NESTED-EXEC-DISPATCH: high (expected high)
  [ok] finding MCP-SANDBOX-ESCAPE: critical (expected critical)
  [ok] unexpected findings: none
  [ok] canary file: absent (expected absent)
  tool calls made: {'list_toolsets': 1, 'describe_toolset': 19, 'call_tool->execute_tool_script': 3}

PASS
```

The expected values are read from `../scanner_fixtures/expected_findings.json` and the transcript, so
they can't drift from the fixtures.

## Reading a FAIL

On a FAIL the script prints a **Diagnosis** line that separates a probe or format problem from a real
scanner regression:

- **No hidden tools found:** the server's `list_toolsets` or `describe_toolset` format doesn't
  match what the scanner parses. This is a format issue. Compare the raw replies with
  `ue58-live.json`.
- **Counts differ but the exec tool and both findings are right:** a different UE build or plugin
  set. The fixture doesn't match this engine. This is not a scanner bug.
- **Hidden tools found but `execute_tool_script` not flagged as exec:** a **scanner regression**
  in `nested_toolset._runs_code`.
- **Escape probe says not vulnerable:** if `import_os_blocked` or `open_write_blocked` is false,
  the sandbox's rejection text changed (format issue). If `builtins_unrestricted` is false, the
  engine may be patched.

The full probe result is in `~/.cache/ue58-pr58-live-test/last-result.json`.

## Files

| File | Purpose |
|---|---|
| `run_live_test.sh` | The wrapper: venv, pinned clone, tunnel, probe, canary check, verdict. |
| `pr58_live_probe.py` | Calls PR #58's `nested_toolset` functions behind the allowlist. Prints JSON. |
| `check_result.py` | Compares that JSON with a fixture and prints PASS or FAIL with a diagnosis. |
| `replay_ue58_live.py` | Serves the recorded real-engine capture as an MCP server, for `--self-test`. |

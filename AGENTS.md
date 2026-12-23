## Goal

The goal of this project is to build a new CLI tool for interacting with 
[Teleport](https://github.com/gravitational/teleport) clusters. 

## Prerequisites

The instructions (spec) are stored in the `client-spec` folder, along with
the harness for creating a live Teleport cluster to test against.

Make sure `client-spec` symlink exists before doing anything at all, and complain/request
to fix it. It must point to `../neo/client-spec/`

## Sequence of preparation steps

- Read `00-overview-and-scope.md` first.
- Read 01-protocol-spec.md, 02-capabilities.md, and 03-open-questions-and-quirks.md before coding.
- Use only proto-minimal/ for wire messages; do not read Teleport Go source.
- Implement the adapter in `harness/README.md`.
- Validate with harness/verify.sh before claiming completion.
- Report spec gaps; never guess silently.
- Keep all experiment outputs in the workspace.

## Design considerations

Begin by building a small reusable protocol core. The core would handle tasks such as 
HTTP ping/login, minimal gRPC/protobuf framing, cert parsing, SSH transport, local 
tunnel helper—and validate it against the harness. 

When I say to smoke-test, start the harness cluster, run the official tsh baseline, 
and confirm 6/6 passes. When confirming, print "PASSED" in bold green color or "FAILED" 
in red, followed by the summary.

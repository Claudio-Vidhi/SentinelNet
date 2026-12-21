# Batfish cross-check of the policy engine

Status: planned, nothing implemented. Development-only: no change to the
product, its dependencies or its installer.

## Why

`services/policy_test/` answers "does this flow pass?" from a configuration.
Its tests were written by the same people who wrote the parser, so a shared
misunderstanding of a vendor's semantics passes them. Batfish (Apache 2.0) is
an independent implementation of the same question. Where the two disagree,
one of them is wrong, and that is worth knowing.

## Question to answer

On the same configuration and the same flow, do the two verdicts match? If
not, which one is right, and why?

## Scope

In: one IOS and one FortiOS sample, single device, IPv4, static routes.

Out: pyATS, PAN-OS, Junos, multi-device paths, OSPF/BGP route computation, any
UI or endpoint, running Batfish in the test suite.

## Data

Only the synthetic configurations already in the tests:
`TestPolicyEngineIOS.CONFIG` (`tests/test_policy_engine.py`) and
`SAMPLE_CONFIG` (`tests/test_policy_fortios.py`). No customer backup, not even
locally, and no Batfish diagnostics upload.

## Steps

1. **Prerequisite.** Docker on the development PC (not on its PATH today).
   Start `batfish/allinone` with its ports bound to `127.0.0.1` only. Record
   the image digest and the `pybatfish` version in the results.
2. **Can Batfish read the samples?** Load both and look at `fileParseStatus`,
   `parseWarning` and `initIssues`. The supported-devices page says "Fortinet"
   without naming features, so this is the first real unknown. If the FortiOS
   sample is not recognised or its policies are not modelled, record that and
   continue with IOS only.
3. **Script** `scripts/dev/batfish_cross_check.py`, run with
   `uv run --with pybatfish`, so `pyproject.toml` and `uv.lock` do not change.
   For each sample:
   - take the flows from `generate_ruleset_examples()`, plus the flows the
     existing tests already assert;
   - set the ingress interface explicitly on both sides;
   - get our verdict from `evaluate(env, flow)` and Batfish's from
     `traceroute`, starting at that interface;
   - print one row per flow: flow, our verdict, Batfish disposition, result.
4. **Triage** every mismatch by hand against the vendor documentation: our
   bug, Batfish bug or gap, or a difference in the question asked.

## Comparing verdicts

| Batfish disposition | Expected from us |
|---|---|
| `ACCEPTED`, `DELIVERED_TO_SUBNET`, `EXITS_NETWORK` | `PERMIT` |
| `DENIED_IN`, `DENIED_OUT` | `DENY` |
| `NO_ROUTE`, `NULL_ROUTED`, `NEIGHBOR_UNREACHABLE`, `INSUFFICIENT_INFO`, `LOOP` | not compared, listed for reading |

Our `UNKNOWN` is a deliberate "cannot tell", so it is never a mismatch. It is
counted on its own: a flow Batfish settles and we do not is a coverage gap.

Known trap: FortiOS policy 30 of the sample references an undefined address on
purpose. We answer `UNKNOWN`; Batfish may drop the policy instead.

## Done when

- Every compared flow is either a match or a mismatch with a written cause.
- Each confirmed bug of ours has a failing test in `tests/test_policy_*.py`.
  Fixes are separate commits on `Dev`.
- A "Results" section is added here: versions, counts, causes.

## Decision after the test

- **Real bugs found:** keep the script and widen the samples (NAT/VIP, VDOM,
  object groups), then PAN-OS and Junos.
- **Only matches, or FortiOS not readable:** write the result here and delete
  the script. Do not add Batfish to the product in either case: it would
  require Docker on every customer installation.

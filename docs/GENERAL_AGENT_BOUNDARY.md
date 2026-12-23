# General Desktop Agent: Boundary First

## Current slice

Phase 5 already routes many operations through `PolicyEngine.evaluate`, which is
the natural enforcement chokepoint. It hard denies generic network egress, forces
`EXTERNAL_SEND` to at least `ASK`, applies the untrusted data firewall, and writes
local audit records. The WhatsApp browser extension is draft only. This is a useful
foundation, but it is not yet the general agent boundary: `ActionRequest.effect` is
supplied by the caller, confirmation details are mostly packed into a summary, and
there is no universal executor that makes bypassing the policy engine impossible.

## Architecture proposal

```text
User request -> Planner -> typed action plan -> Boundary Gateway -> local drivers
                                            |         |
                                            |         +-> audit (local only)
                                            +-> classify effect, bind target,
                                                confirm exact payload, recheck state
```

The planner should produce a sequence of typed intents, not executable Python or
arbitrary shell. It can be a local LLM behind a provider interface; memory stores
user-confirmed aliases and preferences locally. A small deterministic planner is
the first implementation and can only return `respond` or `find_local_file`.
Drivers expose capabilities to the planner through schemas and return observations;
they do not receive raw unrestricted network or OS handles. UI Automation and
browser drivers can be added behind this interface without adding app names to the
planner's dispatch logic.

Driver schemas are static, reviewed artifacts. Only a human-reviewed development
and release path may add or change one. The planner, runtime memory, fetched content,
and generated code cannot author, modify, or hot-load schemas. A newly generated
driver is inert until reviewed, tested, and installed through that path.

Every schema operation has exactly one effect class. A call that both reads and
sends, or otherwise combines effects, is invalid by construction and cannot be
registered. The planner must decompose such work into separate operations; the
gateway authorizes each operation separately. The gateway rejects schema entries
that declare zero or multiple effects.

## The single chokepoint

`BoundaryGateway.execute(intent)` is the only route from a planned intent to a
side effect. The planner runs in a separate, least-privilege process and communicates
with the gateway over a narrow typed IPC protocol. It receives schemas and results,
never driver objects, credentials, or driver process handles. The gateway and driver
processes do not accept planner-supplied code. IPC messages name a registered
operation and supply validated data only. The gateway derives effect from the
human-reviewed operation schema and destination, rather than trusting a
planner-provided label. Every step in a multi-step plan passes through the gateway
independently, including steps created after observations.

All operation parameter validation happens gateway-side against static, reviewed
rules in that operation's schema, alongside its single effect class. Every planner
IPC message is treated as untrusted input, equivalent to a request from an
unauthenticated network client; planner-side validation is advisory and never
trusted. The planner cannot loosen, extend, replace, or bypass schema parameter
rules at runtime.

For any effect that leaves the machine, the gateway freezes an immutable review
envelope containing exact content, resolved destination/account, channel, and
provenance: the ordered upstream steps and fetches that produced or informed the
content, with source identifiers and the relevant excerpts or artifacts shown to
the reviewer. A generic explanation such as “matches your request” is not adequate
provenance. The gateway displays the envelope and records approve/deny. Immediately
before dispatch it re-reads the destination state and verifies the destination,
content, channel, and provenance still match. Any mismatch invalidates and consumes
the token, aborts that confirmation cycle, and requires a new envelope and fresh
human confirmation. It never substitutes changed values under the old approval.
Ambiguous targets require explicit selection. Fetched content remains tainted and
always requires this review. There is no trusted-mode override. A confirmation
token is single-use, short-lived, and bound to the exact envelope and observed
target state. Logging is local, redacted for sensitive IDs, and records the
user-visible envelope after applying sensitive-data redaction rules.

Memory writes for aliases, contact bindings, and preferences are permitted only as
the direct result of a completed, explicit human approval of that specific memory
entry. Planner inference, fetched pages, messages, and other untrusted content can
never create or amend memory entries. Each entry retains its approval provenance
and can be inspected or removed locally.

The existing instant kill switch is checked by the gateway before planning work,
before presenting approval, and again immediately before dispatch. Turning it off
invalidates pending confirmation tokens and cancels queued work. The gateway sends
cancellation to an in-flight driver and waits for its acknowledgement when the
driver supports cancellation; drivers must check cancellation before committing
their effect. If an external service has already accepted an action, cancellation
cannot recall it. The gateway records that outcome locally and stops subsequent
steps. The UI must report whether work was cancelled before dispatch or had already
committed.

The current `PolicyEngine` should become the policy implementation behind this
gateway, not a convention that each skill remembers to call. First migrate existing
drivers to gateway-owned execution, then remove direct driver exposure. Tests should
assert that external dispatch is impossible without a fresh approval bound to the
same exact envelope, that changed targets invalidate approval, that tainted content
cannot skip review, that schemas are static and single-effect, that planner IPC
cannot reach driver capabilities, that unapproved memory writes fail, and that kill
switch cancellation prevents subsequent dispatch. This suite is a standing release
gate: it must pass before and after every planner or driver change, with no
exceptions. Existing Phase 5 WhatsApp draft fill remains a stop point; it must never
click Send or press Enter.

## Iteration plan

1. Keep the current planner trivial and route its only actions through a gateway.
2. Move one read-only local driver behind the gateway and verify its audit trail.
3. Add a draft-only browser driver with explicit target and payload review.
4. Add local LLM planning, then local conversational memory.
5. Add further app drivers only through the same capability boundary.

This document describes the target architecture. Phase 5 does not yet satisfy the
universal gateway or exact external review envelope; those are the next engineering
steps before enabling broader app automation.

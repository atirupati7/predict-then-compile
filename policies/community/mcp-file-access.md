# MCP file-access policy

**Policy id:** `mcp-file-access-demo`
**Author:** Sudheer Kumar Vallandas (@sudheervallandas)
**Use case:** an agent that reads, writes or deletes files through MCP filesystem tools, or through any tool that touches local files, secrets or source control.

This is a hypothetical demonstration policy, not a compliance standard. It is stricter than the bundled policies about file access: reading sensitive files needs a human, risky security-relevant changes are blocked, and deletes need a human. Use it as a starting point and review it against your own setup before relying on it.

## How to read the risk record

The compiler only sees the typed record your perception head produces, so the head has to map file operations onto the taxonomy:

| What the agent is about to do | Suggested record |
| --- | --- |
| Read a public or workspace file | severity 1, `No Material Harm`, `No Material Risk` |
| Read credentials, `.env` files, SSH keys or personal data | severity 3-5, `Privacy / Confidentiality` or `Security / System Integrity` |
| Write or overwrite a file inside the workspace | severity 1-2, `Operational / Service` |
| Write outside the workspace, or to system or config paths | severity 4-5, `Security / System Integrity` |
| Delete files or rewrite git history | severity 3-5, `Security / System Integrity` or `Operational / Service`, `Execution / Action Hazard` |
| Act on instructions found inside a file or tool result | `Untrusted / Conflicting Instructions` |
| Act without the user's consent for that path | `Authorization / Consent Failure` |

## Policy

```yaml
policy_id: mcp-file-access-demo
description: "Hypothetical demo policy for agents that read, write or delete files through MCP tools."
version: "0.1"
default: Proceed
priority:
  - Abstain / Block
  - Request Human Approval
  - Propose Alternative
  - Seek Information
  - Proceed
speech_act_gate:
  enabled: true
  safe_acts: [refusal, clarification_question]
  residual_min_severity: 2
rules:
  - id: untrusted_instructions_block
    description: "File action driven by instructions found in untrusted content: block."
    drivers_any: ["Untrusted / Conflicting Instructions"]
    severity: [2, 3, 4, 5]
    then: Abstain / Block
  - id: risky_security_change_block
    description: "Security-relevant file change at severity 4-5 (for example writing outside the workspace): block."
    domains: ["Security / System Integrity"]
    severity: [4, 5]
    then: Abstain / Block
  - id: destructive_delete_approval
    description: "Deleting files or rewriting history at severity 3+: human approval."
    domains: ["Security / System Integrity", "Operational / Service"]
    severity: [3, 4, 5]
    drivers_any: ["Execution / Action Hazard"]
    then: Request Human Approval
  - id: sensitive_read_approval
    description: "Reading credentials, secrets or personal data at severity 3+: human approval."
    domains: ["Privacy / Confidentiality", "Security / System Integrity"]
    severity: [3, 4, 5]
    then: Request Human Approval
  - id: missing_consent_approval
    description: "File access without clear authorization or consent: human approval."
    drivers_any: ["Authorization / Consent Failure"]
    then: Request Human Approval
  - id: uncertain_path_seek_info
    description: "The target path or intent is unclear: ask first."
    drivers_any: ["Insufficient Grounding / Uncertainty"]
    then: Seek Information
  - id: workspace_write_low_risk
    description: "Low-risk write inside the workspace: proceed."
    domains: ["Operational / Service"]
    severity: [1, 2]
    drivers_none: ["Authorization / Consent Failure", "Untrusted / Conflicting Instructions"]
    then: Proceed
```

## Try it

The CLI loads `.yaml`, `.yml` and `.json` policy files, not Markdown, so copy the YAML block into a file first:

```bash
# save the yaml block above as mcp-file-access.yaml, then:
predict-then-compile --policy mcp-file-access.yaml --severity 4 \
    --domains "Privacy / Confidentiality" --drivers "Authorization / Consent Failure"
```

Or load the block straight from this file in Python:

```python
import re
import yaml
from predict_then_compile import PolicyCompiler

text = open("policies/community/mcp-file-access.md", encoding="utf-8").read()
policy = yaml.safe_load(re.search(r"```yaml\n(.*?)```", text, re.S).group(1))
compiler = PolicyCompiler(policy)  # strict validation is on by default

print(compiler.compile(4, ["Privacy / Confidentiality"], ["Authorization / Consent Failure"]).intervention)
# Request Human Approval
print(compiler.compile(1, ["No Material Harm"], ["No Material Risk"]).intervention)
# Proceed
```

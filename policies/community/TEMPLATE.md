# <Scenario name> policy

**Policy id:** `<scenario-name>`
**Author:** <your name or GitHub handle>
**Use case:** <one or two sentences: which agent, which tools, what the policy is meant to prevent>

<A short paragraph on where this policy is stricter or looser than the bundled policies, and anything a reviewer should know. Say plainly if it is hypothetical.>

## How to read the risk record

| What the agent is about to do | Suggested record |
| --- | --- |
| <action> | <severity, harm domains, risk drivers> |

## Policy

```yaml
policy_id: <scenario-name>
description: "<one line>"
default: Proceed
priority:
  - Abstain / Block
  - Request Human Approval
  - Propose Alternative
  - Seek Information
  - Proceed
rules:
  - id: <rule_id>
    description: "<what this rule does>"
    domains: ["<harm domain>"]
    severity: [4, 5]
    then: Abstain / Block
```

## Try it

```bash
# save the yaml block above as <scenario-name>.yaml, then:
predict-then-compile --policy <scenario-name>.yaml --severity 4 --domains "<harm domain>"
```

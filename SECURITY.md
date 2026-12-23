# Security policy

## Supported versions

Predict-then-Compile is alpha software. Security fixes go into the latest release on PyPI, so please upgrade to the newest version before reporting a problem.

| Version | Supported |
| --- | --- |
| 2.4.x | Yes |
| Older releases | No, please upgrade |

## Reporting a vulnerability

Please don't open a public issue for a suspected vulnerability.

To report one privately, email the maintainer at [vallandassudheer@gmail.com](mailto:vallandassudheer@gmail.com) with "predict-then-compile security" in the subject.

It helps to include the affected version, a small policy file or risk record that reproduces the problem, what you expected, and what actually happened.

You should get a first reply within 7 days. If the report is confirmed, the fix and a note in [CHANGELOG.md](CHANGELOG.md) will follow in the next release, and you'll be credited unless you'd rather not be. If it turns out not to be a security issue, I'll say why and, if it makes sense, move it to a normal issue.

## Scope

Things that are worth reporting include:

- A policy or risk record that makes the compiler crash, hang, or skip validation in a way a caller can't catch.
- Invalid input that is accepted and ends up with a more permissive intervention than the policy allows, instead of failing closed.
- The CLI, hook, or MCP server running commands, writing files, making network calls, or printing secret values when it shouldn't.
- A packaged release that doesn't match the tagged source.

The bundled perception heads (`baseline_tfidf.py`, `llm_head.py`) are research baselines, and the bundled policies are demonstrations. A wrong prediction from a perception head, or a policy that is too permissive for your use case, is a limitation rather than a vulnerability, but bug reports about them are still welcome in the issue tracker.

## Checks run on the code

- `pytest` runs on Python 3.9 to 3.13 in CI for every push and pull request, and `mypy` type-checks the package.
- Policy files are parsed with `yaml.safe_load`, so a policy can't construct arbitrary Python objects.
- `bandit -r predict_then_compile` is run before releases to catch common Python security issues.

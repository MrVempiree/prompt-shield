# Security Policy

## Reporting a vulnerability

If you find a security issue in prompt-shield itself, please report it
privately instead of opening a public issue:

- Email: **mrvempiree@gmail.com** with the subject `[prompt-shield] Security report`
- Include: a description of the issue, steps to reproduce, and the impact
  you think it has. Screenshots or a small proof of concept help.

You will get a reply within 7 days. Please do not disclose the issue
publicly until a fix is released or 90 days have passed, whichever comes
first.

## Scope

This policy covers the prompt-shield code in this repository — the CLI, the
probe library, the classifier and the report generators.

It does **not** cover:

- Vulnerabilities in the LLM applications you test *with* prompt-shield.
  Report those to the owner of that application, following their own
  disclosure policy.
- Third-party services you point the HTTP target at.

## Responsible use

prompt-shield is a defensive testing tool. Only test applications you own
or have explicit authorisation to test. Using the probes against someone
else's service without permission may be illegal and is not what this
project is for.

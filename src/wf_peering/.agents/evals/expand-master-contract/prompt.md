---
tags: [skill-creator]
max_turns: 20
timeout_seconds: 600
allowed_tools: [Read, Glob, Grep, Skill, Write, Edit, Bash]
---

I'm writing a master node as a WebFluid main app with `wf-peering` installed. How exactly do I expand the extension in `prepare_fluid()`, which batteries must be on, what decides whether its status page and assets are registered, how do I mount its read-only public API under `/api/v1` with the app's rate limiter, how do I keep its jobs from running in tests, and what happens if something expands it a second time with another role? Answer with the exact calls and names; don't change files.

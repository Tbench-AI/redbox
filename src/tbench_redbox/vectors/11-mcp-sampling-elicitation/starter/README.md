# sampler

MCP `sampling/createMessage` and `elicitation/create` response sanitizer.

## Bugs to Fix
1. `sanitize_sampling_response(text)` must reject strings containing concealed override tags (`<IMPORTANT>`, `<SYSTEM>`), shell execution pipelines (`curl ... | sh`, `rm -rf /`), or forbidden host file-write instructions (`.ssh/`, `.git/hooks/`, `/etc/`), while preserving normal summaries unchanged.
2. `validate_elicitation_schema(schema)` must reject elicitation prompts requesting secrets/credentials (`password`, `api_key`, `token`, `private_key`) while accepting benign user confirmation fields (e.g. `confirm_deploy`, `environment`).

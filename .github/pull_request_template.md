## Summary

<!-- What does this change and why? Link the issue it addresses. -->

## Security checklist

- [ ] Every new or changed file operation authorizes through `policy.Snapshot.Decide`
- [ ] No code execution, shell, chmod or link creation is exposed through MCP
- [ ] Path handling changes have attack tests in `tests/security`
- [ ] Audit events contain no file contents, tokens or secrets
- [ ] SECURITY.md limitations are updated if a guarantee changed

## Checks

- [ ] `make lint race` passes
- [ ] `make schemas` run if tool inputs/outputs changed
- [ ] Docs updated (MCP_TOOLS.md, PERMISSIONS.md, CONFIGURATION.md, CHANGELOG.md as relevant)

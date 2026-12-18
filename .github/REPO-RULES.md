# Repo rules

1. No secrets, ever: no keys, passwords, tokens, access codes, SMTP or API
   credentials. They live in the server's own config or the host's secret
   settings, never in Git, not even for one commit.
2. Nothing from a paid lab or product: no paid screens, scoring, answer keys,
   playbooks or access-code lists. A free sample may be public only if it
   shows none of the real paid screens or playbook.
3. Public repos hold only material that is meant to be free.
4. Check before every push and before making any new repo. The repo-guard
   check runs on every push; GitHub push protection blocks known secret types.
5. If a secret was ever committed, treat it as exposed: change it at its
   source first, then clean the history.

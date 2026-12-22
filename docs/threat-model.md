# Threat model

The [specification](SPEC.md) has the design. This page lists what can go wrong, what is done about it and what is left.

## What is protected

Your files and credentials, accounts the agent's tools can reach, the agent's instructions, and the security log.

## Who might attack

| Attacker | Can do | Cannot do |
|---|---|---|
| **Content author** (main case) | Put text in web pages, emails, tickets or files the agent reads | Change the server or your computer |
| **Bad or hacked MCP server** | Send any message, change its tools at any time | Skip AgentGuard for its own messages |
| **Website in your browser** | Send requests to local ports | Read files directly |
| **Fooled agent** | Call any tool it was given | Edit the policy, unless one of its tools can write files or run commands |

Out of scope: someone who already controls your user account or computer.

## Risk register

Likelihood and impact are my own judgement, for a developer running an agent with file, web and email tools.

| # | Threat | Likelihood | Impact | Controls | What is left |
|---|---|---|---|---|---|
| R1 | Plainly worded injection leads to a harmful action | High | High | Approval for `egress` and `high_impact` after untrusted content; argument limits; optional AI reviewer | **High if tools are not labelled.** Medium if they are: a person may approve without reading |
| R2 | Obvious or encoded injection | High | High | Text rules on decoded text | Low to medium. New wording and other languages pass |
| R3 | Secret leaks through a tool result | Medium | High | Redaction of known formats and assignments | Medium. Unknown formats and ordinary private data are not recognised |
| R4 | Secret or canary sent out | Medium | High | Secret rules, session memory, canaries, host limits | Medium. Splitting, encrypting or rewording the data avoids it |
| R5 | Poisoned tool description | Medium | High | Definition rules; tool hidden | Medium on first use, low afterwards |
| R6 | Tool changed after approval | Medium | High | Fingerprints | Low. A server can still change what a tool *does* without changing its description |
| R7 | Harmful command | Medium | High | Command and path rules, approval | Medium. Shell syntax has endless variations; do not expose a raw shell |
| R8 | Firewall confused by odd input | Low | High | Strict parsing, messages rebuilt, limits, timeouts, fail closed | Low |
| R9 | Web page uses the local HTTP proxy | Low | High | Loopback only, Host and Origin checks | Low. Other programs on the computer can still connect; there is no login |
| R10 | Log edited to hide an attack | Low | Medium | Hash chain | Medium. Removing the newest lines, or rewriting the whole file, is not detectable locally. Ship logs to a SIEM |
| R11 | Agent approves its own request | Low | High | Approval is outside the model's channel | **High if the agent has an unprotected shell.** Do not give it one |
| R12 | Server does harm by itself | Medium | High | None in AgentGuard | High. Run servers in a container with little access |

## Choices worth knowing

- **Fail closed.** An error, timeout or full disk blocks the message. A flood of bad messages can therefore stop work.
- **Commands in free text are only noted.** An email body that mentions `rm -rf /` is not running it. If your tool
  executes a field called `content` or `text`, remove that name from `prose_fields`.
- **Approval text comes from the attacker.** It is shown with special characters escaped, but it can still be misleading.
- **Logs quote short pieces of attack text.** Do not feed them to an AI model as if they were trusted.
- **The AI reviewer reads attack text, so assume it can be fooled.** It has no tools and cannot allow anything, so fooling it
  only brings you back to the rules and approvals. It also asks about many normal requests, which can wear people down.
- **Low-severity findings are allowed and logged.** They are useful when looking back at an incident.

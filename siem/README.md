# SIEM content

`sigma/` is the source. `build.py` turns it into `splunk/savedsearches.conf` and `sentinel/*.kql`.

| Tested | Not tested |
|---|---|
| Each Sigma rule runs, as SQL, over logs from real attacks in `tests/test_siem.py`. It must match its attack and must not match normal traffic | The Splunk files on a running Splunk server |
| The generated files match the Sigma rules (checked in CI) | The Sentinel queries and transform in a live workspace |

## Splunk

1. Copy `splunk/*.conf` into an app's `local` folder and fix the path in `inputs.conf`.
2. Restart Splunk. Then search `sourcetype="agentguard:json"`.

## Microsoft Sentinel

1. Create a custom table `AgentGuard_CL` with the columns listed at the end of `sentinel/transform.kql`.
2. Send the `.jsonl` file with the Azure Monitor Agent and a custom JSON log data collection rule. Use
   `transform.kql` as its transform.
3. Make a scheduled analytics rule from each query.

## Triage: what to do with an alert

1. **Read the record.** `event.reason` says why. `agentguard.outcome` says whether it was stopped (`block`, `denied`,
   `timeout`) or a person allowed it. If `agentguard.enforced` is `false`, it was only logged: treat the attack as having
   gone through.
2. **Follow the session.** Search for the same `agentguard.session`. What did the agent read just before? That is
   usually where the attack text came from.
3. **Check what left.** Look for allowed calls to tools labelled `egress` earlier in the session.
4. **Contain.** Stop using the server or source. If a secret was involved, rotate it even if the call was blocked.
5. **For a held tool,** run `agentguard tools list <server>`, compare the new definition with the old release and approve it
   only if the change is explained.
6. **Close or tune.** For a false alarm, prefer a narrow `ignore_rules` entry on one tool to turning a rule down for all.

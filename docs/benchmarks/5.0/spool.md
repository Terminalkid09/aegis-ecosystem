# Agent spool survives a Brain outage without losing accepted events

date: 2026-12-18
commit: working tree on `5.0/w3-closure`
image tag: source tree; no outage host available in this lab
command: `cd aegis-agent && go test ./internal/spool/... -run TestSpool -count=1 -v`
raw output: not measured on a service-controlled host yet (see below)
result: **not executed on a host with service control**. Unit tests cover the
bounded spool file format, replay ordering and quota accounting; a live
Brain-stop → send → Brain-start transcript has not been recorded because this
Windows host runs the local Aegis agent service and stopping it requires
elevation / changes the host service state.
does not prove: real outage recovery, disk-flush behavior under an unexpected
power loss, or agent memory use during a long backlog. Missing input: a
disposable Windows/Linux host where the agent service can be stopped and
started without touching operator data.

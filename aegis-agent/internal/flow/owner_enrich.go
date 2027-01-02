package flow

// EnrichOwners attaches PID/process identities from a /proc socket snapshot to
// live flow entries. A socket tuple matches either flow direction, so inbound
// accepted connections resolve from the server-side local tuple. Existing
// conflicting identities are never replaced.
func (t *Table) EnrichOwners(index SocketOwnerIndex) int {
	if len(index) == 0 {
		return 0
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	changed := 0
	for _, ent := range t.entries {
		owner, ok := index[SocketKey{
			Proto: ent.rec.Proto, SrcIP: canonicalIP(ent.rec.SrcIP), SrcPort: ent.rec.SrcPort,
			DstIP: canonicalIP(ent.rec.DstIP), DstPort: ent.rec.DstPort,
		}]
		if !ok {
			owner, ok = index[SocketKey{
				Proto: ent.rec.Proto, SrcIP: canonicalIP(ent.rec.DstIP), SrcPort: ent.rec.DstPort,
				DstIP: canonicalIP(ent.rec.SrcIP), DstPort: ent.rec.SrcPort,
			}]
		}
		if !ok {
			continue
		}
		beforePID, beforeName := ent.rec.OwnerPID, ent.rec.OwnerProcess
		mergeOwnerIdentity(&ent.rec, Record{OwnerPID: owner.PID, OwnerProcess: owner.Process})
		if ent.rec.OwnerPID != beforePID || ent.rec.OwnerProcess != beforeName {
			changed++
		}
	}
	t.stats.OwnerEnriched += int64(changed)
	return changed
}

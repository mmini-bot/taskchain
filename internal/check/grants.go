package check

import (
	"github.com/mmini-bot/taskchain/internal/grant"
	"github.com/mmini-bot/taskchain/internal/record"
)

func (c *checker) grantPlacements() []grant.Placement {
	if c.t == nil || len(c.t.Placements) == 0 {
		return nil
	}
	out := make([]grant.Placement, 0, len(c.t.Placements))
	for _, p := range c.t.Placements {
		out = append(out, grant.Placement{
			Clock: p.Clock, Point: p.Point, Record: p.Record, Side: p.Side,
		})
	}
	return out
}

// actFromAcceptance builds the grant act that an acceptance performs, from
// its offer body and offer terms.
func (c *checker) actFromAcceptance(it *ItemState, ar *record.Record) (grant.Act, bool) {
	var zero grant.Act
	if ar == nil || ar.Header.Type != record.TypeAcceptance {
		return zero, false
	}
	ref := c.getRef(ar.Header.OfferDigest)
	if ref == nil || ref.rec == nil {
		return zero, false
	}
	offer := ref.rec
	if offer.Header.Type != record.TypeOffer || offer.Header.Item != ar.Header.Item || offer.Header.Terms != ar.Header.Terms {
		return zero, false
	}
	ob, ok := offer.Payload.(*record.OfferBody)
	if !ok || ob.OfferTerms == nil {
		return zero, false
	}
	return grant.Act{
		Item:        ar.Header.Item,
		Terms:       ar.Header.Terms,
		Stage:       ob.Stage,
		Role:        ob.Role,
		Acceptor:    ar.Header.Signer,
		OfferSigner: offer.Header.Signer,
		Exposed:     ob.OfferTerms.Exposed,
	}, true
}

// grantUses returns the counting acceptances in the item that match g's
// target and cite it. A known rejected or pending acceptance uses nothing;
// acceptances not yet evaluated in this pass remain candidates so that
// unordered uses are detected deterministically.
func (c *checker) grantUses(it *ItemState, g *record.Record, current *record.Record, local bool) [][32]byte {
	if g == nil || g.Header.Type != record.TypeGrant || g.Header.GrantCount != 1 {
		return nil
	}
	var uses [][32]byte
	for _, ar := range it.Records {
		if ar.Header.Type != record.TypeAcceptance {
			continue
		}
		if current != nil && ar.Digest() == current.Digest() {
			continue
		}
		if c.evalValidity(it, ar.Digest(), local).State != Valid {
			continue
		}
		ab, ok := ar.Payload.(*record.AcceptanceBody)
		if !ok {
			continue
		}
		cites := false
		for _, gd := range ab.Permission.Grants {
			if gd == g.Digest() {
				cites = true
				break
			}
		}
		if !cites {
			continue
		}
		act, ok := c.actFromAcceptance(it, ar)
		if !ok {
			continue
		}
		if grant.MatchesAct(g, act).Status != grant.Pass {
			continue
		}
		verdicts := it.VerdictLocal
		if !local {
			verdicts = it.VerdictFinal
		}
		if v := verdicts[ar.Digest()]; v == "rejected" || v == "pending" {
			continue
		}
		uses = append(uses, ar.Digest())
	}
	sortDigests(uses)
	return uses
}

func (c *checker) grantQuery(act *grant.Act, actDigest [32]byte, actHistory map[[32]byte]bool, uses [][32]byte) grant.Query {
	return grant.Query{
		AllHeldWithdrawals: c.withdrawals,
		ActHistory:         actHistory,
		HistoryOf: func(x [32]byte) (map[[32]byte]bool, bool) {
			hh := c.history(x, nil)
			if hh == nil {
				return nil, false
			}
			return hh.set, true
		},
		RecordOf:   c.getRec,
		ActDigest:  actDigest,
		Exposed:    act.Exposed,
		Binding:    c.grantBinding,
		Act:        act,
		Placements: c.grantPlacements(),
		Uses:       uses,
	}
}

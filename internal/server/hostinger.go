package server

import (
	"cmp"
	"context"
	"fmt"
	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/store"
	"slices"
	"strings"
)

type PendingOrder struct{ ID string }

func (e *PendingOrder) Error() string {
	return "Hostinger order " + e.ID + " is waiting for payment. Finish the VPS setup in hPanel."
}

type Denied string

func (e Denied) Error() string { return string(e) }

// A failed setup may already have charged the account. Never repeat a purchase.
func purchase(ctx context.Context, a *app.App, t *store.Row, params payload) (any, error) {
	setup := object(params["setup"])
	if !strings.Contains(store.String(setup["hostname"]), ".") {
		delete(setup, "hostname")
	}
	before, err := CloudList(ctx, a, t, "virtual-machines", "")
	if err != nil {
		return nil, err
	}
	known := map[int64]bool{}
	for _, item := range before {
		known[store.ToInt(object(item)["id"])] = true
	}
	path := providers["hostinger"].machines
	raw, _, err := cloudRequest(ctx, a, "hostinger", t.Str("token"), "POST", path, params)
	if err == nil {
		if store.ToInt(object(object(raw)["virtual_machine"])["id"]) == 0 {
			id := store.String(object(raw)["id"])
			if id == "" {
				id = "unknown"
			}
			return nil, &PendingOrder{id}
		}
		return raw, nil
	}
	after, lookupErr := CloudList(ctx, a, t, "virtual-machines", "")
	if lookupErr != nil {
		return nil, err
	}
	var vm payload
	for _, item := range after {
		id := store.ToInt(object(item)["id"])
		if id <= 0 || known[id] {
			continue
		}
		if vm != nil {
			return nil, err
		}
		vm = object(item)
	}
	if vm == nil {
		return nil, err
	}
	if vm["state"] == "initial" {
		endpoint := fmt.Sprintf("%s/%d/setup", path, store.ToInt(vm["id"]))
		if v, _, e := cloudRequest(ctx, a, "hostinger", t.Str("token"), "POST", endpoint, setup); e == nil && object(v)["id"] == vm["id"] {
			vm = object(v)
		}
	}
	return payload{"virtual_machine": vm}, nil
}

func HostingerPrices(items []any) []any {
	var prices []any
	for _, v := range items {
		item := object(v)
		_, size, _ := strings.Cut(store.String(item["id"]), "-vps-kvm")
		for _, entry := range list(item["prices"]) {
			p := object(entry)
			if p == nil || store.String(p["id"]) == "" {
				continue
			}
			months := max(1, store.ToInt(p["period"]))
			if strings.HasPrefix(strings.ToLower(store.String(p["period_unit"])), "year") {
				months *= 12
			}
			currency := strings.ToUpper(cmp.Or(store.String(p["currency"]), "USD"))
			renewal := store.ToInt(p["price"])
			initial := renewal
			if p["first_period_price"] != nil {
				initial = store.ToInt(p["first_period_price"])
			}
			if p["price"] == nil {
				renewal = initial
			}
			period := "months"
			if months == 1 {
				period = "month"
			}
			name := cmp.Or(store.String(item["name"]), store.String(item["id"]))
			label := fmt.Sprintf("%s — %s %.2f for %d %s, then %s %.2f", name, currency, float64(initial)/100, months, period, currency, float64(renewal)/100)
			prices = append(prices, payload{"id": p["id"], "name": label, "size": store.ToInt(size), "months": months})
		}
	}
	slices.SortStableFunc(prices, func(x, y any) int {
		for _, key := range []string{"size", "months"} {
			if diff := store.ToInt(object(x)[key]) - store.ToInt(object(y)[key]); diff != 0 {
				return int(diff)
			}
		}
		return 0
	})
	return prices
}

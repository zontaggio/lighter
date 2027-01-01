package server

import (
	"cmp"
	"slices"

	"github.com/zontaggio/lighter/internal/store"
)

type Fleet struct {
	Online, Reporting, Attention              int
	CPU, Memory, Disk, Load, PeakLoad, RX, TX float64
	Busiest                                   string
}

func FleetSummary(rows []map[string]any) Fleet {
	var f Fleet
	var memory, disk, peak float64
	for _, row := range rows {
		if row["online"] != true {
			continue
		}
		f.Online++
		if row["reporting"] == false || row["cpu"] == nil {
			continue
		}
		f.Reporting++
		cpu, load := number(row["cpu"]), number(row["load1"])
		if f.Reporting == 1 || cpu > peak {
			peak = cpu
			f.Busiest = store.String(row["name"])
		}
		f.CPU += cpu
		f.Load += load
		f.PeakLoad = max(f.PeakLoad, load)
		f.Memory += number(row["memUsed"])
		memory += number(row["memTotal"])
		f.Disk += number(row["diskUsed"])
		disk += number(row["diskTotal"])
		f.RX += number(row["netRx"])
		f.TX += number(row["netTx"])
		if cpu >= 90 || number(row["diskPercent"]) >= 90 || number(row["memTotal"]) > 0 && number(row["memUsed"]) >= .9*number(row["memTotal"]) {
			f.Attention++
		}
	}
	f.CPU /= float64(max(1, f.Reporting))
	f.Load /= float64(max(1, f.Reporting))
	f.Memory = 100 * f.Memory / max(1, memory)
	f.Disk = 100 * f.Disk / max(1, disk)
	return f
}

func MergeSeries(series [][][2]float64, average bool) [][2]float64 {
	sums := map[float64]float64{}
	count := map[float64]int{}
	for _, rows := range series {
		for _, v := range rows {
			sums[v[0]] += v[1]
			count[v[0]]++
		}
	}
	out := make([][2]float64, 0, len(sums))
	for t, v := range sums {
		if average {
			v /= float64(count[t])
		}
		out = append(out, [2]float64{t, v})
	}
	slices.SortFunc(out, func(a, b [2]float64) int { return cmp.Compare(a[0], b[0]) })
	return out
}

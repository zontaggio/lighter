// Package schedule runs the instance and resource schedules.
package schedule

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

var aliases = map[string]string{"every_minute": "* * * * *", "hourly": "0 * * * *", "daily": "0 0 * * *", "weekly": "0 0 * * 0", "monthly": "0 0 1 * *", "yearly": "0 0 1 1 *", "@annually": "0 0 1 1 *", "@midnight": "0 0 * * *"}

type Cron struct {
	fields    [5]uint64
	day, week string
	fixedHour bool
}

func Parse(expr string) (Cron, error) {
	var c Cron
	bad := fmt.Errorf("invalid cron expression %q", expr)
	if v := aliases[expr]; v != "" {
		expr = v
	} else if strings.HasPrefix(expr, "@") && expr != "@every_minute" {
		expr = aliases[expr[1:]]
	}
	parts := strings.Fields(strings.ToUpper(expr))
	if len(parts) != 5 {
		return c, bad
	}
	c.day, c.week = parts[2], parts[4]
	c.fixedHour = !strings.ContainsAny(parts[1], "*/")
	if c.day == "?" && c.week == "?" {
		return c, bad
	}
	for i, s := range parts {
		lo, hi := ([5]int{0, 0, 1, 1, 0})[i], ([5]int{59, 23, 31, 12, 7})[i]
		if i == 3 || i == 4 {
			names := "JAN FEB MAR APR MAY JUN JUL AUG SEP OCT NOV DEC"
			if i == 4 {
				names = "SUN MON TUE WED THU FRI SAT"
			}
			for n, name := range strings.Fields(names) {
				s = strings.ReplaceAll(s, name, strconv.Itoa(lo+n))
			}
			if i == 4 {
				c.week = s
			}
		}
		if (i == 2 || i == 4) && s == "?" {
			s = "*"
		}
		if i == 2 && s == "L" {
			continue
		}
		if i == 2 && strings.HasSuffix(s, "W") {
			if d, e := strconv.Atoi(strings.TrimSuffix(s, "W")); e != nil || d < 1 || d > 31 {
				return Cron{}, bad
			}
			continue
		}
		if i == 4 && (strings.HasSuffix(s, "L") || strings.Contains(s, "#")) {
			d, n, has := strings.Cut(strings.TrimSuffix(s, "L"), "#")
			if len(d) != 1 || d[0] < '0' || d[0] > '7' || has && (len(n) != 1 || n[0] < '1' || n[0] > '5' || strings.HasSuffix(s, "L")) {
				return Cron{}, bad
			}
			continue
		}
		for _, item := range strings.Split(s, ",") {
			span, stepText, stepped := strings.Cut(item, "/")
			step := 1
			if stepped {
				v, e := strconv.Atoi(stepText)
				if e != nil || v <= 0 || v > hi+1 {
					return Cron{}, bad
				}
				step = v
			}
			start, end := lo, hi
			if span != "*" {
				first, last, ranged := strings.Cut(span, "-")
				v, e := strconv.Atoi(first)
				if e != nil {
					return Cron{}, bad
				}
				start = v
				if ranged {
					end, e = strconv.Atoi(last)
					if e != nil {
						return Cron{}, bad
					}
				} else if !stepped {
					end = start
				}
			}
			if start < lo || start > end || end > hi {
				return Cron{}, bad
			}
			for n := start; n <= end; n += step {
				c.fields[i] |= 1 << n
			}
		}
	}
	return c, nil
}

func (c Cron) has(i, n int) bool { return c.fields[i]&(1<<n) != 0 }
func (c Cron) date(t time.Time) bool {
	if !c.has(3, int(t.Month())) {
		return false
	}
	day, dow := t.Day(), int(t.Weekday())
	dom := c.has(2, day)
	week := c.has(4, dow) || dow == 0 && c.has(4, 7)
	last := time.Date(t.Year(), t.Month()+1, 0, 12, 0, 0, 0, t.Location()).Day()
	if c.day == "L" {
		dom = day == last
	}
	if strings.HasSuffix(c.day, "W") {
		d, _ := strconv.Atoi(strings.TrimSuffix(c.day, "W"))
		if d <= last {
			switch time.Date(t.Year(), t.Month(), d, 12, 0, 0, 0, t.Location()).Weekday() {
			case time.Saturday:
				if d == 1 {
					d += 2
				} else {
					d--
				}
			case time.Sunday:
				if d == last {
					d -= 2
				} else {
					d++
				}
			}
			dom = day == d
		}
	}
	if strings.HasSuffix(c.week, "L") {
		week = dow == int(c.week[0]-'0')%7 && day+7 > last
	}
	if len(c.week) == 3 && c.week[1] == '#' {
		week = dow == int(c.week[0]-'0')%7 && (day-1)/7+1 == int(c.week[2]-'0')
	}
	if c.day == "*" || c.day == "?" || c.week == "*" || c.week == "?" {
		return dom && week
	}
	return dom || week
}
func (c Cron) Due(t time.Time) bool { return c.has(0, t.Minute()) && c.has(1, t.Hour()) && c.date(t) }
func (c Cron) Next(after time.Time) time.Time {
	t := after.Truncate(time.Minute).Add(time.Minute)
	end := after.AddDate(8, 0, 1)
	for t.Before(end) {
		if !c.date(t) {
			t = time.Date(t.Year(), t.Month(), t.Day()+1, 0, 0, 0, 0, t.Location())
			continue
		}
		if !c.has(1, t.Hour()) {
			t = t.Add(time.Duration(60-t.Minute()) * time.Minute)
			continue
		}
		if c.has(0, t.Minute()) {
			return t
		}
		t = t.Add(time.Minute)
	}
	return time.Time{}
}
